"""Omni-Memory V2 SQLite store.

Implements the exact V2 core DDL from schema.sql (PRAGMA foreign_keys = ON,
WAL, busy_timeout = 2500, user_version = 2) plus explicit additive tables for
receipt caching, turn provenance, legacy V1 aliases, conflict pairs, actual
budget/cost telemetry, adapter installation history, read observations, and
read-only external (Specular) artifacts.

All queries use bound SQL parameters. Immutable claim versions, models, and
results are never mutated in place.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Collection, Iterable, Iterator, Optional

from . import config, gitmeta


CORE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scope (
  id TEXT PRIMARY KEY, worktree TEXT NOT NULL, ref TEXT NOT NULL,
  snapshot TEXT NOT NULL, index_state TEXT NOT NULL
    CHECK(index_state IN ('partial','current','dirty','unsupported')),
  UNIQUE(worktree,ref)
);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN
    ('user','agent','source','project_policy','history','legacy','trace')),
  origin TEXT NOT NULL, source_digest TEXT NOT NULL, excerpt TEXT,
  observed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS claim (
  id TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
  kind TEXT NOT NULL CHECK(kind IN ('rule','reason','observation','hypothesis')),
  wording TEXT NOT NULL, predicate_json TEXT, conditions_json TEXT NOT NULL,
  authority TEXT NOT NULL CHECK(authority IN ('inferred','user_stated','project_contract','legacy')),
  prior_version INTEGER, created_at INTEGER NOT NULL,
  PRIMARY KEY(id,version),
  FOREIGN KEY(id,prior_version) REFERENCES claim(id,version)
);
CREATE TABLE IF NOT EXISTS support (
  claim_id TEXT NOT NULL, version INTEGER NOT NULL,
  evidence_id TEXT NOT NULL REFERENCES evidence(id),
  relation TEXT NOT NULL CHECK(relation IN ('supports','contradicts','motivates')),
  PRIMARY KEY(claim_id,version,evidence_id,relation),
  FOREIGN KEY(claim_id,version) REFERENCES claim(id,version)
);
CREATE TABLE IF NOT EXISTS active (
  scope_id TEXT NOT NULL REFERENCES scope(id), claim_id TEXT NOT NULL, version INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('candidate','active','disputed','retired')),
  pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)),
  PRIMARY KEY(scope_id,claim_id,version),
  FOREIGN KEY(claim_id,version) REFERENCES claim(id,version)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_current ON active(scope_id,claim_id) WHERE state='active';
CREATE TABLE IF NOT EXISTS node (
  scope_id TEXT NOT NULL REFERENCES scope(id), key TEXT NOT NULL, digest TEXT NOT NULL,
  path TEXT, facts_json TEXT NOT NULL, PRIMARY KEY(scope_id,key)
);
CREATE INDEX IF NOT EXISTS node_path ON node(scope_id,path);
CREATE TABLE IF NOT EXISTS dep (
  scope_id TEXT NOT NULL REFERENCES scope(id), dependent TEXT NOT NULL,
  dependency TEXT NOT NULL, role TEXT NOT NULL,
  resolution TEXT NOT NULL CHECK(resolution IN ('exact','possible','unknown')),
  provenance TEXT NOT NULL, PRIMARY KEY(scope_id,dependent,dependency,role)
);
CREATE INDEX IF NOT EXISTS reverse_dep ON dep(scope_id,dependency);
CREATE TABLE IF NOT EXISTS model (
  digest TEXT PRIMARY KEY, ir_json TEXT NOT NULL, generator_version TEXT NOT NULL,
  bounds_json TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS result (
  id TEXT PRIMARY KEY, input_key TEXT NOT NULL, stage TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN
    ('complete','counterexample','fits','mismatch','partial','unknown','error')),
  manifest_json TEXT NOT NULL, detail_json TEXT NOT NULL, witness_json TEXT,
  cpu_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER, created_at INTEGER NOT NULL,
  UNIQUE(id,input_key,stage)
);
CREATE INDEX IF NOT EXISTS by_input ON result(input_key,stage,created_at);
CREATE TABLE IF NOT EXISTS target (
  scope_id TEXT NOT NULL, claim_id TEXT NOT NULL, version INTEGER NOT NULL,
  stage TEXT NOT NULL CHECK(stage IN ('model','trace')),
  generation INTEGER NOT NULL, input_key TEXT NOT NULL,
  model_digest TEXT REFERENCES model(digest), published TEXT,
  PRIMARY KEY(scope_id,claim_id,version,stage),
  FOREIGN KEY(scope_id,claim_id,version) REFERENCES active(scope_id,claim_id,version),
  FOREIGN KEY(published,input_key,stage) REFERENCES result(id,input_key,stage)
);
CREATE TABLE IF NOT EXISTS job (
  id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, claim_id TEXT NOT NULL, version INTEGER NOT NULL,
  stage TEXT NOT NULL, generation INTEGER NOT NULL, input_key TEXT NOT NULL,
  payload_json TEXT NOT NULL, priority INTEGER NOT NULL, due_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('queued','leased','done','obsolete','paused')),
  lease_token TEXT, lease_until INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
  UNIQUE(scope_id,claim_id,version,stage,generation),
  FOREIGN KEY(scope_id,claim_id,version,stage) REFERENCES target(scope_id,claim_id,version,stage)
);
CREATE INDEX IF NOT EXISTS ready ON job(state,due_at,priority);
CREATE TABLE IF NOT EXISTS applied (
  scope_id TEXT NOT NULL REFERENCES scope(id), event_id TEXT NOT NULL,
  payload_digest TEXT NOT NULL, receipt_json TEXT NOT NULL,
  PRIMARY KEY(scope_id,event_id)
);
"""

ANCILLARY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS repo_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipt_cache (
  token TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES scope(id),
  kind TEXT NOT NULL CHECK(kind IN ('receipt','cursor')),
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS receipt_expires ON receipt_cache(expires_at);
CREATE TABLE IF NOT EXISTS turn_registry (
  scope_id TEXT NOT NULL REFERENCES scope(id),
  turn_ref TEXT NOT NULL,
  speaker TEXT NOT NULL CHECK(speaker IN ('user','agent','system')),
  text_digest TEXT NOT NULL,
  text_excerpt TEXT NOT NULL,
  observed_at INTEGER NOT NULL,
  PRIMARY KEY(scope_id, turn_ref)
);
CREATE TABLE IF NOT EXISTS legacy_alias (
  source_store TEXT NOT NULL,
  legacy_id TEXT NOT NULL,
  claim_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  meta_json TEXT NOT NULL,
  PRIMARY KEY(source_store, legacy_id),
  FOREIGN KEY(claim_id, version) REFERENCES claim(id, version)
);
CREATE TABLE IF NOT EXISTS conflict_pair (
  scope_id TEXT NOT NULL REFERENCES scope(id),
  claim_a TEXT NOT NULL,
  version_a INTEGER NOT NULL,
  claim_b TEXT NOT NULL,
  version_b INTEGER NOT NULL,
  reason TEXT NOT NULL,
  resolved INTEGER NOT NULL DEFAULT 0 CHECK(resolved IN (0,1)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(scope_id, claim_a, version_a, claim_b, version_b)
);
CREATE TABLE IF NOT EXISTS budget_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  cpu_ms INTEGER NOT NULL DEFAULT 0,
  input_tokens INTEGER,
  output_tokens INTEGER,
  input_bytes INTEGER NOT NULL DEFAULT 0,
  cache_hit INTEGER NOT NULL DEFAULT 0 CHECK(cache_hit IN (0,1)),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS budget_recent ON budget_log(created_at, kind);
CREATE TABLE IF NOT EXISTS adapter_install (
  id TEXT PRIMARY KEY,
  host TEXT NOT NULL,
  target_path TEXT NOT NULL,
  backup_sha256 TEXT,
  installed_sha256 TEXT NOT NULL,
  meta_json TEXT NOT NULL,
  installed_at INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);
CREATE TABLE IF NOT EXISTS external_artifact (
  id TEXT PRIMARY KEY,
  scope_id TEXT NOT NULL REFERENCES scope(id),
  source_kind TEXT NOT NULL,
  root_dir TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  artifact_type TEXT NOT NULL,
  digest TEXT NOT NULL,
  meta_json TEXT NOT NULL,
  imported_at INTEGER NOT NULL,
  UNIQUE(scope_id, source_kind, root_dir, rel_path)
);
CREATE TABLE IF NOT EXISTS hook_delivery (
  scope_id TEXT NOT NULL REFERENCES scope(id),
  session_id TEXT NOT NULL,
  target_key TEXT NOT NULL,
  delivery_digest TEXT NOT NULL,
  delivered_at INTEGER NOT NULL,
  PRIMARY KEY(scope_id, session_id, target_key)
);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex
    return f"{prefix}{raw}" if prefix else raw


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Deterministic UTF-8 JSON representation."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def store_path_for_repo(root: Path, settings: Optional[config.Settings] = None) -> tuple[Path, str]:
    """Return `(db_path, repo_id)` for a repository outside source control."""
    cfg = settings or config.load_settings()
    rid = gitmeta.repo_id_for(root)
    if cfg.store_dir is not None:
        base = cfg.store_dir
        if base.suffix == ".db":
            return base, rid
        return base / "repos" / rid / "v2.db", rid
    return cfg.data_root / "repos" / rid / "v2.db", rid


def scope_id_for(worktree: str, ref: str) -> str:
    return hashlib.sha256(f"omni-memory:scope:v2:{worktree}\0{ref}".encode("utf-8")).hexdigest()[:24]


class Scope:
    __slots__ = ("id", "worktree", "ref", "snapshot", "index_state")

    def __init__(self, id: str, worktree: str, ref: str, snapshot: str, index_state: str) -> None:
        self.id = id
        self.worktree = worktree
        self.ref = ref
        self.snapshot = snapshot
        self.index_state = index_state


class V2Store:
    """Transactional SQLite store for Omni-Memory V2."""

    def __init__(self, db_path: Path, repo_root: Optional[Path] = None, repo_id: Optional[str] = None):
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.repo_root = Path(repo_root).resolve() if repo_root else None
        self.repo_id = repo_id or (gitmeta.repo_id_for(self.repo_root) if self.repo_root else "")
        self.conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA busy_timeout = 2500")
        self._init_schema()

    def _init_schema(self) -> None:
        ver = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if ver == 2:
            # Fast-path read check: avoid DDL write lock on every warm open!
            has_anc = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hook_delivery'"
            ).fetchone()
            if has_anc is None:
                self.conn.executescript(ANCILLARY_SCHEMA_SQL)
                self.conn.execute("PRAGMA foreign_keys = ON")
            return
        if ver not in (0, 2):
            raise RuntimeError(f"Unsupported store user_version={ver} at {self.db_path}")
        self.conn.executescript(CORE_SCHEMA_SQL)
        self.conn.executescript(ANCILLARY_SCHEMA_SQL)
        self.conn.execute("PRAGMA foreign_keys = ON")
        with self.transaction():
            self.conn.execute("PRAGMA user_version = 2")
            if self.repo_id:
                self.conn.execute(
                    "INSERT OR IGNORE INTO repo_meta(key, value) VALUES (?, ?)",
                    ("repo_id", self.repo_id),
                )
            if self.repo_root:
                self.conn.execute(
                    "INSERT OR IGNORE INTO repo_meta(key, value) VALUES (?, ?)",
                    ("git_common_dir", str(gitmeta.git_common_dir(self.repo_root))),
                )

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "V2Store":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        if self.conn.in_transaction:
            yield self.conn
            return
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
            self.conn.execute("COMMIT")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    # ── Scope management ────────────────────────────────────────────────

    @staticmethod
    def _strip_epoch_suffix(ref: str) -> str:
        """Strip internal `#e<epoch>` disambiguation suffix so logical `Scope.ref` is always clean (D-R6-12)."""
        if "#e" in ref:
            base, tail = ref.rsplit("#e", 1)
            if tail.isdigit():
                return base
        return ref

    @staticmethod
    def _read_branch_reflog_info(common_dir: Path, ref: str) -> tuple[Optional[str], Optional[str]]:
        """Read `(origin_sig, last_line)` from `.git/logs/refs/heads/<ref>` in pure Python (0 subprocesses!).

        Includes file inode (`st_ino`) in `origin_sig` so even same-second `git branch -D` + recreate
        on the identical commit is detected immediately (D-R5-05 / D-R5-11 / D-R6-07).
        """
        log_file = common_dir / "logs" / "refs" / "heads" / ref
        if not log_file.is_file():
            return None, None
        try:
            st = log_file.stat()
            with log_file.open("r", encoding="utf-8", errors="replace") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
            if not lines:
                return None, None
            origin_sig = f"{st.st_ino}:{lines[0]}"
            return origin_sig, lines[-1]
        except OSError:
            return None, None

    def ensure_scope(
        self,
        worktree: str | Path,
        ref: str,
        snapshot: str,
        index_state: str = "partial",
        *,
        mark_dirty_on_drift: bool = False,
    ) -> Scope:
        wt_path = Path(worktree).resolve()
        wt = str(wt_path)
        ref = self._strip_epoch_suffix(ref)
        epoch_key = f"branch_epoch:{wt}:{ref}"
        epoch = int(self.get_meta(epoch_key, "0") or "0")
        eff_ref = ref if epoch == 0 else f"{ref}#e{epoch}"
        sid = scope_id_for(wt, eff_ref)

        # D4-06, D-R5-04/05/11 & D-R6-07: Detect deleted-and-recreated (including same-second via inode!)
        # OR `git checkout -B` force-reset to an unrelated commit!
        is_named_branch = ref not in ("local", "unborn") and not ref.startswith("detached:")
        cur_head = ""
        cur_origin: Optional[str] = None
        if is_named_branch:
            info = gitmeta.probe_repo(wt_path)
            if info.is_repo:
                cur_head = info.head if info.ref == ref else ""
                cur_origin, last_reflog = self._read_branch_reflog_info(info.common_dir, ref)
                prev_origin = self.get_meta(f"scope_branch_origin:{sid}")
                prev_tip = self.get_meta(f"scope_branch_tip:{sid}")
                bump_epoch = False
                if cur_origin and prev_origin and cur_origin != prev_origin:
                    bump_epoch = True
                elif (
                    cur_head
                    and prev_tip
                    and cur_head != prev_tip
                    and last_reflog
                    and ("\treset: moving to " in last_reflog or "\tbranch: Reset to " in last_reflog)
                ):
                    # Force-reset (`git checkout -B` / `git reset --hard`) to a commit that does NOT
                    # have `prev_tip` as an ancestor is an unrelated branch lineage -> isolate!
                    rc_anc, _ = gitmeta._git(wt_path, "merge-base", "--is-ancestor", prev_tip, cur_head)
                    if rc_anc != 0:
                        bump_epoch = True
                if bump_epoch:
                    epoch += 1
                    self.set_meta(epoch_key, str(epoch))
                    eff_ref = f"{ref}#e{epoch}"
                    sid = scope_id_for(wt, eff_ref)

        # Fast read path when scope exists with identical snapshot (0 write locks!)
        row = self.conn.execute("SELECT * FROM scope WHERE id = ?", (sid,)).fetchone()
        if row is not None and row["snapshot"] == snapshot:
            if is_named_branch and cur_origin and self.get_meta(f"scope_branch_origin:{sid}") != cur_origin:
                self.set_meta(f"scope_branch_origin:{sid}", cur_origin)
            return Scope(
                id=row["id"],
                worktree=row["worktree"],
                ref=ref,
                snapshot=row["snapshot"],
                index_state=row["index_state"],
            )
        with self.transaction():
            row = self.conn.execute("SELECT * FROM scope WHERE id = ?", (sid,)).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO scope(id, worktree, ref, snapshot, index_state) VALUES (?, ?, ?, ?, ?)",
                    (sid, wt, eff_ref, snapshot, index_state),
                )
                # D4-07 & D-R5-06: When committing on detached HEAD (1 or more commits before next call!),
                # walk up to 32 ancestor commits to find the nearest existing detached scope in this SAME
                # worktree and inherit live claims, rule bindings, AND open conflict pairs!
                if ref.startswith("detached:") and (wt_path / ".git").exists():
                    rc_p, out_p = gitmeta._git(wt_path, "rev-list", "--max-count=32", "HEAD")
                    if rc_p == 0 and out_p.strip():
                        anc_shas = [ln.strip()[:12] for ln in out_p.splitlines() if ln.strip()][1:]
                        parent_sid: Optional[str] = None
                        for asha in anc_shas:
                            cand_sid = scope_id_for(wt, f"detached:{asha}")
                            if cand_sid == sid:
                                continue
                            if self.conn.execute("SELECT 1 FROM scope WHERE id = ?", (cand_sid,)).fetchone() is not None:
                                parent_sid = cand_sid
                                break
                        if parent_sid is not None:
                            self.conn.execute(
                                "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) "
                                "SELECT ?, claim_id, version, state, pinned FROM active "
                                "WHERE scope_id = ? AND state IN ('active','candidate','disputed')",
                                (sid, parent_sid),
                            )
                            self.conn.execute(
                                "INSERT OR IGNORE INTO node(scope_id, key, digest, path, facts_json) "
                                "SELECT ?, key, digest, path, facts_json FROM node "
                                "WHERE scope_id = ? AND key LIKE 'rule:%'",
                                (sid, parent_sid),
                            )
                            self.conn.execute(
                                "INSERT OR IGNORE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "SELECT ?, dependent, dependency, role, resolution, provenance FROM dep "
                                "WHERE scope_id = ? AND dependent LIKE 'rule:%'",
                                (sid, parent_sid),
                            )
                            self.conn.execute(
                                "INSERT OR IGNORE INTO conflict_pair("
                                "scope_id, claim_a, version_a, claim_b, version_b, reason, resolved, created_at) "
                                "SELECT ?, claim_a, version_a, claim_b, version_b, reason, resolved, created_at "
                                "FROM conflict_pair WHERE scope_id = ? AND resolved = 0",
                                (sid, parent_sid),
                            )
                self._record_branch_position(sid, is_named_branch, cur_origin, cur_head)
                return Scope(id=sid, worktree=wt, ref=ref, snapshot=snapshot, index_state=index_state)
            new_state = row["index_state"]
            if row["snapshot"] != snapshot:
                if mark_dirty_on_drift and new_state == "current":
                    new_state = "dirty"
                self.conn.execute(
                    "UPDATE scope SET snapshot = ?, index_state = ? WHERE id = ?",
                    (snapshot, new_state, sid),
                )
            self._record_branch_position(sid, is_named_branch, cur_origin, cur_head)
            return Scope(
                id=row["id"],
                worktree=row["worktree"],
                ref=ref,
                snapshot=snapshot,
                index_state=new_state,
            )

    def _record_branch_position(
        self, sid: str, is_named_branch: bool, origin: Optional[str], tip: Optional[str]
    ) -> None:
        if is_named_branch and origin:
            self.set_meta(f"scope_branch_origin:{sid}", origin)
        if is_named_branch and tip:
            self.set_meta(f"scope_branch_tip:{sid}", tip)

    def _scope_from_row(self, row: sqlite3.Row) -> Scope:
        return Scope(
            id=row["id"],
            worktree=row["worktree"],
            ref=self._strip_epoch_suffix(row["ref"]),
            snapshot=row["snapshot"],
            index_state=row["index_state"],
        )

    def get_scope(self, scope_id: str) -> Optional[Scope]:
        row = self.conn.execute("SELECT * FROM scope WHERE id = ?", (scope_id,)).fetchone()
        return self._scope_from_row(row) if row is not None else None

    def set_scope_state(self, scope_id: str, index_state: str, snapshot: Optional[str] = None) -> None:
        with self.transaction():
            if snapshot is not None:
                self.conn.execute(
                    "UPDATE scope SET index_state = ?, snapshot = ? WHERE id = ?",
                    (index_state, snapshot, scope_id),
                )
            else:
                self.conn.execute(
                    "UPDATE scope SET index_state = ? WHERE id = ?",
                    (index_state, scope_id),
                )

    def list_scopes(self) -> list[Scope]:
        rows = self.conn.execute("SELECT * FROM scope ORDER BY worktree, ref").fetchall()
        return [self._scope_from_row(r) for r in rows]

    # ── Metadata & telemetry ────────────────────────────────────────────

    def set_meta(self, key: str, value: Any) -> None:
        encoded = value if isinstance(value, str) else canonical_json(value)
        with self.transaction():
            self.conn.execute(
                "INSERT INTO repo_meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, encoded),
            )

    def get_meta(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.conn.execute("SELECT value FROM repo_meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row is not None else default

    # ── Graph & target writes (callers own the transaction) ─────────────

    def put_node(self, scope_id: str, key: str, digest: str, path: Optional[str], facts_json: str) -> None:
        self.conn.execute(
            "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, key) DO UPDATE SET "
            "digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
            (scope_id, key, digest, path, facts_json),
        )

    def put_dep(
        self, scope_id: str, dependent: str, dependency: str, role: str, resolution: str, provenance: str
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (scope_id, dependent, dependency, role, resolution, provenance),
        )

    def call_closure(self, scope_id: str, symbol_keys: Iterable[str]) -> list[str]:
        """Return `symbol_keys` plus every symbol reachable over outgoing `calls` edges."""
        found = list(dict.fromkeys(symbol_keys))
        seen = set(found)
        for cur in found:  # `found` grows while we walk it (BFS)
            for row in self.conn.execute(
                "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'calls'",
                (scope_id, cur),
            ).fetchall():
                callee = row["dependency"]
                if callee.startswith("symbol:") and callee not in seen:
                    seen.add(callee)
                    found.append(callee)
        return found

    def shared_resources(self, scope_id: str, symbol_keys: Collection[str]) -> set[str]:
        """Return `field:`/`resource:` keys directly connected to any of `symbol_keys`."""
        ph = ",".join("?" * len(symbol_keys))
        rows = self.conn.execute(
            f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
            f"AND (dependent IN ({ph}) OR dependency IN ({ph}))",
            (scope_id, *symbol_keys, *symbol_keys),
        ).fetchall()
        return {
            ep for r in rows for ep in (r["dependent"], r["dependency"])
            if ep.startswith(("field:", "resource:"))
        }

    def put_model_target(
        self, scope_id: str, claim_id: str, version: int, generation: int, input_key: str,
        model_digest: str, published: Optional[str] = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
            "VALUES (?, ?, ?, 'model', ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, claim_id, version, stage) DO UPDATE SET "
            "generation=excluded.generation, input_key=excluded.input_key, "
            "model_digest=excluded.model_digest, published=excluded.published",
            (scope_id, claim_id, version, generation, input_key, model_digest, published),
        )

    def withdraw_target(self, scope_id: str, claim_id: str, version: int, stage: str) -> None:
        """Drop the published result and bump the generation so in-flight jobs are rejected."""
        self.conn.execute(
            "UPDATE target SET published = NULL, generation = generation + 1 "
            "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
            (scope_id, claim_id, version, stage),
        )

    def queue_model_job(
        self, job_id: str, scope_id: str, claim_id: str, version: int, generation: int, input_key: str,
        payload: dict[str, Any],
    ) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO job("
            "id, scope_id, claim_id, version, stage, generation, input_key, payload_json, "
            "priority, due_at, state, lease_token, lease_until, attempts) "
            "VALUES (?, ?, ?, ?, 'model', ?, ?, ?, 10, ?, 'queued', NULL, NULL, 0)",
            (job_id, scope_id, claim_id, version, generation, input_key, canonical_json(payload), now_ms()),
        )

    def obsolete_pending_jobs(self, scope_id: str, claim_id: str, version: int) -> None:
        self.conn.execute(
            "UPDATE job SET state = 'obsolete' "
            "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model' "
            "AND state IN ('queued','paused')",
            (scope_id, claim_id, version),
        )

    def record_budget(
        self,
        scope_id: str,
        kind: str,
        *,
        cpu_ms: int = 0,
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
        input_bytes: int = 0,
        cache_hit: bool = False,
    ) -> None:
        with self.transaction():
            self.conn.execute(
                "INSERT INTO budget_log(scope_id, kind, cpu_ms, input_tokens, output_tokens, "
                "input_bytes, cache_hit, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scope_id,
                    kind,
                    int(cpu_ms),
                    input_tokens,
                    output_tokens,
                    int(input_bytes),
                    1 if cache_hit else 0,
                    now_ms(),
                ),
            )

    def rolling_checker_ms(self, window_ms: int = 3600_000) -> int:
        cutoff = now_ms() - window_ms
        row = self.conn.execute(
            "SELECT COALESCE(SUM(cpu_ms), 0) AS total FROM budget_log "
            "WHERE kind IN ('sany','tlc','check') AND created_at >= ?",
            (cutoff,),
        ).fetchone()
        return int(row["total"]) if row else 0

    def budget_summary(self) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT kind, COUNT(*) AS calls, COALESCE(SUM(cpu_ms),0) AS cpu_ms, "
            "COALESCE(SUM(input_bytes),0) AS input_bytes, "
            "COALESCE(SUM(cache_hit),0) AS cache_hits, "
            "SUM(input_tokens) AS in_tok, SUM(output_tokens) AS out_tok "
            "FROM budget_log GROUP BY kind"
        ).fetchall()
        by_kind: dict[str, Any] = {}
        for r in rows:
            by_kind[r["kind"]] = {
                "calls": int(r["calls"]),
                "cpu_ms": int(r["cpu_ms"]),
                "input_bytes": int(r["input_bytes"]),
                "cache_hits": int(r["cache_hits"]),
                "input_tokens": int(r["in_tok"]) if r["in_tok"] is not None else None,
                "output_tokens": int(r["out_tok"]) if r["out_tok"] is not None else None,
            }
        prov_row = self.conn.execute(
            "SELECT COUNT(*) FROM budget_log WHERE kind = 'provider_request'"
        ).fetchone()
        return {
            "rolling_hour_checker_ms": self.rolling_checker_ms(),
            "provider_requests": int(prov_row[0]) if prov_row else 0,
            "by_kind": by_kind,
        }

    # ── Receipt & cursor cache ──────────────────────────────────────────

    def put_receipt(
        self,
        scope_id: str,
        kind: str,
        payload: dict[str, Any],
        ttl_ms: int = config.DEFAULT_RECEIPT_TTL_MS,
    ) -> str:
        token = f"{'rcpt' if kind == 'receipt' else 'cur'}_{uuid.uuid4().hex[:20]}"
        ts = now_ms()
        with self.transaction():
            self.conn.execute("DELETE FROM receipt_cache WHERE expires_at < ?", (ts,))
            self.conn.execute(
                "INSERT INTO receipt_cache(token, scope_id, kind, payload_json, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (token, scope_id, kind, canonical_json(payload), ts, ts + ttl_ms),
            )
        return token

    def get_receipt(self, token: str, kind: Optional[str] = None) -> Optional[dict[str, Any]]:
        ts = now_ms()
        if kind:
            row = self.conn.execute(
                "SELECT * FROM receipt_cache WHERE token = ? AND kind = ? AND expires_at >= ?",
                (token, kind, ts),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT * FROM receipt_cache WHERE token = ? AND expires_at >= ?",
                (token, ts),
            ).fetchone()
        if row is None:
            return None
        return {
            "token": row["token"],
            "scope_id": row["scope_id"],
            "kind": row["kind"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }

    # ── Evidence & Turn Registry ────────────────────────────────────────

    def register_turn(
        self,
        scope_id: str,
        turn_ref: str,
        speaker: str,
        text: str,
        max_excerpt: int = 4000,
    ) -> str:
        """Record authenticated turn metadata (digest + bounded redacted excerpt) immutably (B-03 / B4-SEC-PATH-05 / B6-TRUNC-01).

        Existing `turn_ref` entries are immutable: re-registering identical text is idempotent,
        but attempting to overwrite an existing `turn_ref` with different text raises ValueError.
        """
        from . import claims as claims_mod

        clean_turn_ref, _ = claims_mod.redact_secrets(str(turn_ref))
        redacted_text, _ = claims_mod.redact_secrets(text)
        digest = sha256_text(text)
        stripped = redacted_text.strip()
        if len(stripped) <= max_excerpt:
            excerpt = stripped
        else:
            # B6-TRUNC-01: Preserve BOTH head AND tail when truncating long turns, and check the full text
            # for hypothetical/retraction/question/negation/exception qualifiers so trailing retractions are NEVER lost!
            tail_budget = min(600, max_excerpt // 4)
            head_budget = max(100, max_excerpt - tail_budget - 40)
            mid = stripped[head_budget:-tail_budget]
            import re as _re_trunc
            mid_has_qual = (
                claims_mod.is_hypothetical_statement(stripped)
                or bool(claims_mod._SUFFIX_QUALIFIER_RE.search(mid))
                or bool(claims_mod._EXCEPTION_CLAUSE_RE.search(mid))
                or bool(claims_mod._STRICT_NEGATION_RE.search(mid))
                or bool(_re_trunc.search(r"\b(?:if|when|unless|only\s+if|only\s+when)\b", mid, _re_trunc.IGNORECASE))
            )
            marker = "\n[TRUNCATED_QUALIFIER?]\n" if mid_has_qual else "\n[...]\n"
            excerpt = f"{stripped[:head_budget]}{marker}{stripped[-tail_budget:]}"[:max_excerpt]
        with self.transaction():
            existing = self.conn.execute(
                "SELECT text_digest FROM turn_registry WHERE scope_id = ? AND turn_ref = ?",
                (scope_id, clean_turn_ref),
            ).fetchone()
            if existing is not None:
                if existing["text_digest"] == digest:
                    return digest
                raise ValueError(f"turn_ref '{clean_turn_ref}' already exists with different content (immutable).")
            self.conn.execute(
                "INSERT INTO turn_registry(scope_id, turn_ref, speaker, text_digest, text_excerpt, observed_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scope_id, clean_turn_ref, speaker, digest, excerpt, now_ms()),
            )
        return digest

    def get_turn(self, scope_id: str, turn_ref: str) -> Optional[dict[str, Any]]:
        from . import claims as claims_mod

        clean_turn_ref, _ = claims_mod.redact_secrets(str(turn_ref))
        row = self.conn.execute(
            "SELECT * FROM turn_registry WHERE scope_id = ? AND turn_ref = ?",
            (scope_id, clean_turn_ref),
        ).fetchone()
        return dict(row) if row else None

    # ── Nodes & Dependencies ────────────────────────────────────────────

    def get_node(self, scope_id: str, key: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM node WHERE scope_id = ? AND key = ?",
            (scope_id, key),
        ).fetchone()
        if row is None:
            return None
        return {
            "scope_id": row["scope_id"],
            "key": row["key"],
            "digest": row["digest"],
            "path": row["path"],
            "facts": json.loads(row["facts_json"]),
        }
