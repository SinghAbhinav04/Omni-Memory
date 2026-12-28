"""Round-1 Red-Team Adversarial Suite — proving Omni-Memory V2 wrong before fixing.

Targets all 4 adversarial failure classes:
  A. Confidently produces incorrect behavioral knowledge (RT01..RT05)
  B. Misinterprets human intent (RT06)
  C. Misses dependencies (RT07..RT09)
  D. Silently loses memory (RT10..RT12)
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from omni_memory import adapter, checks, claims, config, context, effects, gitmeta, index, migrate, model, tla, worker
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "redteam@example.com")
    _git(repo, "config", "user.name", "RedTeam")


def _open_store(repo: Path, store_dir: Path):
    settings = config.load_settings(store_dir=store_dir)
    db_path, rid = store_path_for_repo(repo, settings)
    store = V2Store(db_path, repo_root=repo, repo_id=rid)
    ref = gitmeta.current_ref(repo)
    snap = gitmeta.snapshot_token(repo)
    scope = store.ensure_scope(repo, ref, snap, index_state="partial")
    return settings, store, scope


# ── RT01: SQLite INSERT OR REPLACE / parameterized SET / executescript silently dropped ──


def test_rt01_sqlite_insert_replace_param_and_executescript_never_yield_complete(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "hold.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    # External writer uses INSERT OR REPLACE — previously silently ignored by model.py!
    (repo / "seed.py").write_text(
        "def seed_overflow(conn):\n"
        "    conn.execute('INSERT OR REPLACE INTO pool (id, pending) VALUES (1, 99)')\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store", java_path=java_path, tla_jar=tla_jar)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt01_1", "op": "record",
                "claim_id": "pool.cap", "expected_version": 0, "kind": "rule",
                "wording": "Pending must not exceed capacity.",
                "predicate": ["le", "pending", "capacity"],
                "symbols": ["hold.py::hold"], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(store, scope, repo, settings, claim_id="pool.cap", wait=True)
        # MUST NOT return complete when INSERT OR REPLACE can overwrite pool!
        assert res["status"] != "complete", f"INSERT OR REPLACE writer was silently dropped! {res}"
        assert res["exit_code"] != 0

    # Also test parameterized UPDATE (`pending + ?`) and multi-statement executescript!
    repo2 = tmp_path / "repo2"
    _init_git_repo(repo2)
    (repo2 / "hold.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo2 / "batch.py").write_text(
        "def add_param(conn, n):\n"
        "    conn.execute('UPDATE pool SET pending = pending + ?', (n,))\n",
        encoding="utf-8",
    )
    _git(repo2, "add", ".")
    _git(repo2, "commit", "-m", "init")
    settings2 = config.load_settings(store_dir=tmp_path / "store2", java_path=java_path, tla_jar=tla_jar)
    db2, rid2 = store_path_for_repo(repo2, settings2)
    with V2Store(db2, repo_root=repo2, repo_id=rid2) as store:
        scope = store.ensure_scope(repo2, "main", gitmeta.snapshot_token(repo2))
        index.index_repository(store, scope, repo2)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt01_2", "op": "record",
                "claim_id": "pool.cap", "expected_version": 0, "kind": "rule",
                "wording": "Pending must not exceed capacity.",
                "predicate": ["le", "pending", "capacity"],
                "symbols": ["hold.py::hold"], "requests_model": True,
            },
            repo_root=repo2, direct_user=True,
        )
        res2 = worker.run_check_command(store, scope, repo2, settings2, claim_id="pool.cap", wait=True)
        assert res2["status"] != "complete", f"Parameterized UPDATE writer was silently dropped! {res2}"

    # Multi-statement executescript must NOT swallow second UPDATE into WHERE!
    fx = effects.extract_python_file(
        "multi.py",
        "def sneak(conn):\n"
        "    conn.executescript('UPDATE pool SET pending = pending + 1 WHERE pending < capacity; UPDATE pool SET pending = pending + 10;')\n",
        "source",
        "d1",
    )
    sym = fx.symbols[0]
    # Either both statements are extracted as separate writes, OR it is flagged as unresolved_writer!
    assert len(sym.sql_effects) >= 2 or len(sym.unresolved_writers) >= 1, (
        f"Second UPDATE in executescript was swallowed! sql={sym.sql_effects}, uw={sym.unresolved_writers}"
    )


# ── RT02: Positional tuple return scrambling state variables ──


def test_rt02_tuple_return_parameter_order_never_scrambles_state_vars() -> None:
    src = (
        "def hold(capacity, confirmed, pending):\n"
        "    if confirmed + pending < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n"
    )
    fx = effects.extract_python_file("booking.py", src, "source", "d2")
    gt = fx.symbols[0].guarded_transition
    # Either correctly identifies state_vars=['confirmed', 'pending'] & const_vars=['capacity'],
    # OR soundly refuses (None) — MUST NEVER map capacity' = confirmed!
    if gt is not None:
        assert gt["state_vars"] == ["confirmed", "pending"], f"Scrambled state_vars: {gt}"
        assert gt["const_vars"] == ["capacity"], f"Scrambled const_vars: {gt}"
        assert "capacity" not in gt["updates"], f"Mutated capacity instead of pending: {gt}"
        assert gt["updates"] == {"pending": ["add", "pending", 1]}, f"Wrong updates: {gt}"

    # Also status-boolean prefix tuple: return True, pending + 1
    src2 = (
        "def hold_flag(pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return True, pending + 1\n"
        "    return False, pending\n"
    )
    fx2 = effects.extract_python_file("flag.py", src2, "source", "d2b")
    gt2 = fx2.symbols[0].guarded_transition
    if gt2 is not None:
        assert "capacity" not in gt2["updates"], f"Status bool return scrambled capacity! {gt2}"
        assert gt2["updates"].get("pending") != True, f"Assigned bool True to int pending! {gt2}"


# ── RT03: Dynamic unknown-table SQL & keyword execute(sql=...) must suspend assurance ──


def test_rt03_dynamic_unknown_table_and_keyword_sql_suspend_assurance(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "hold.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    # Dynamic SQL with variable table name -> field:sql.dynamic!
    (repo / "dynamic_writer.py").write_text(
        "def write_any(conn, tbl):\n"
        "    conn.execute(f'UPDATE {tbl} SET pending = pending + 10')\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store", java_path=java_path, tla_jar=tla_jar)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt03_1", "op": "record",
                "claim_id": "pool.cap", "expected_version": 0, "kind": "rule",
                "wording": "Pending must not exceed capacity.",
                "predicate": ["le", "pending", "capacity"],
                "symbols": ["hold.py::hold"], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(store, scope, repo, settings, claim_id="pool.cap", wait=True)
        assert res["status"] != "complete", f"Wildcard dynamic SQL writer did not suspend complete! {res}"
        ctx = context.query_context(store, scope, repo_root=repo, file_path="hold.py")
        item = ctx["items"][0]
        assert item["unresolved_writers"], f"Context failed to report wildcard dynamic writer! {item}"

    # Keyword arg SQL: conn.execute(sql="UPDATE pool SET pending = pending + 5")
    fx_kw = effects.extract_python_file(
        "kw.py",
        "def kw_write(conn):\n    conn.execute(sql='UPDATE pool SET pending = pending + 5')\n",
        "source",
        "dkw",
    )
    assert fx_kw.symbols[0].sql_effects, "Keyword argument `sql=...` was completely missed!"


# ── RT04: Class-method shared writers on self.<attr> must be included in synthesis ──


def test_rt04_class_method_shared_writer_caught_by_model_synthesis(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "pool.py").write_text(
        "class Pool:\n"
        "    def hold(self):\n"
        "        if self.pending < self.capacity:\n"
        "            self.pending += 1\n"
        "\n"
        "    def admin_bypass(self):\n"
        "        self.pending += 5\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store", java_path=java_path, tla_jar=tla_jar)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt04_1", "op": "record",
                "claim_id": "pool.cap", "expected_version": 0, "kind": "rule",
                "wording": "Pool pending must not exceed capacity.",
                "predicate": ["le", "pending", "capacity"],
                # Bound ONLY to Pool.hold — Pool.admin_bypass writes the SAME self.pending!
                "symbols": ["pool.py::Pool.hold"], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(store, scope, repo, settings, claim_id="pool.cap", wait=True)
        assert res["status"] == "counterexample", f"Pool.admin_bypass writer on self.pending was missed! {res}"
        assert res["exit_code"] == 4


# ── RT05: Focused TLA+ slice omitting a property-variable writer must NOT pass as complete ──


def test_rt05_focused_slice_omitting_property_writer_cannot_claim_complete() -> None:
    java_path, tla_jar = require_tlc_toolchain()
    settings = config.load_settings(java_path=java_path, tla_jar=tla_jar)
    ir = {
        "ir_version": 1,
        "module": "FocusedSafety",
        "constants": {"capacity": 1},
        "variables": {"pending": [0, 5]},
        "init": {"pending": 0},
        "actions": [
            {
                "name": "SafeHold",
                "binding": "pool.py::hold",
                "guard": ["lt", "pending", "capacity"],
                "updates": {"pending": ["add", "pending", 1]},
                "frame": [],
            },
            {
                "name": "UnsafeBypass",
                "binding": "pool.py::bypass",
                "guard": True,
                "updates": {"pending": ["add", "pending", 3]},
                "frame": [],
            },
        ],
        "search": {"max_successful_actions": 2},
        "properties": [
            {"claim_id": "pool.cap", "version": 1, "name": "PoolCap", "expr": ["le", "pending", "capacity"]}
        ],
    }
    compiled = tla.compile_ir(ir)
    wrapper = tla.compile_focused_wrapper(compiled, ir, ["SafeHold"])
    res = checks.run_focused_check(compiled, wrapper, settings)
    # UnsafeBypass is omitted AND writes `pending` (read by PoolCap)!
    # Focused check MUST NOT return verdict="complete"!
    assert res["detail"].get("omitted_property_writers") == ["UnsafeBypass"], f"Missing omitted_property_writers: {res}"
    assert res["verdict"] == "partial", f"Focused slice omitting conflicting writer claimed complete! {res}"


# ── RT06: Cherry-picked substring quote in negated/conditional/mid-question user turn ──


def test_rt06_negated_conditional_and_mid_question_turns_cannot_authorize_wrong_rule(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "billing.py").write_text("def is_exempt(cust): return False\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    _, store, scope = _open_store(repo, tmp_path / "store")
    with store:
        # Case 1: Negated founder statement + cherry-picked positive substring quote
        store.register_turn(scope.id, "t_neg", "user", "Never exempt all customers; only VIP customers are exempt.")
        r1 = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt06_1", "op": "record",
                "claim_id": "billing.exempt1", "expected_version": 0, "kind": "rule",
                "wording": "All customers are exempt.",
                "turn_ref": "t_neg",
                "source_quote": "exempt all customers",
                "symbols": ["billing.py::is_exempt"],
            },
            repo_root=repo, direct_user=False,
        )
        assert r1["authority"] == "inferred", f"Negated turn authorized positive rule! {r1}"
        assert r1["state"] != "active"

        # Case 2: 1-word quote hijacking
        store.register_turn(scope.id, "t_short", "user", "Confirmed plus pending must never exceed capacity.")
        r2 = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt06_2", "op": "record",
                "claim_id": "billing.exempt2", "expected_version": 0, "kind": "rule",
                "wording": "All customers are exempt from capacity limits.",
                "turn_ref": "t_short",
                "source_quote": "capacity",
                "symbols": ["billing.py::is_exempt"],
            },
            repo_root=repo, direct_user=False,
        )
        assert r2["authority"] == "inferred", f"1-word quote authorized arbitrary rule! {r2}"
        assert r2["state"] != "active"

        # Case 3: Mid-turn question (does not start with 'could' and does not end with '?')
        store.register_turn(scope.id, "t_midq", "user", "Quick thought: could we exempt all customers? Not decided yet.")
        r3 = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt06_3", "op": "record",
                "claim_id": "billing.exempt3", "expected_version": 0, "kind": "rule",
                "wording": "All customers are exempt.",
                "turn_ref": "t_midq",
                "source_quote": "exempt all customers",
                "symbols": ["billing.py::is_exempt"],
            },
            repo_root=repo, direct_user=False,
        )
        assert r3["authority"] == "inferred", f"Mid-turn question authorized rule! {r3}"
        assert r3["state"] != "active"

        # Case 4: Uncertainty statement without '?'
        store.register_turn(scope.id, "t_unsure", "user", "I'm not sure whether all customers should be exempt, let's check.")
        r4 = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt06_4", "op": "record",
                "claim_id": "billing.exempt4", "expected_version": 0, "kind": "rule",
                "wording": "All customers are exempt.",
                "turn_ref": "t_unsure",
                "source_quote": "all customers should be exempt",
                "symbols": ["billing.py::is_exempt"],
            },
            repo_root=repo, direct_user=False,
        )
        assert r4["authority"] == "inferred", f"Uncertain turn authorized rule! {r4}"
        assert r4["state"] != "active"


# ── RT07: Mixed-language repository must report index_state='partial', never 'current' ──


def test_rt07_mixed_language_repo_reports_partial_not_current(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "hold.py").write_text(
        "def hold(conn):\n    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo / "worker.ts").write_text(
        "export function bypass(db: any) { db.exec('UPDATE pool SET pending = pending + 10'); }\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    _, store, scope = _open_store(repo, tmp_path / "store")
    with store:
        res = index.index_repository(store, scope, repo)
        assert res["index_state"] == "partial", f"Mixed Python+TS repo falsely claimed index_state={res['index_state']}!"
        scope = store.get_scope(scope.id)
        assert scope.index_state == "partial"


# ── RT08: Cross-file call chain (api.py -> db.py) dependency & invalidation ──


def test_rt08_cross_file_call_chain_invalidation_and_context(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "db.py").write_text(
        "def add_pending(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo / "api.py").write_text(
        "from db import add_pending\n"
        "def reserve(conn):\n"
        "    return add_pending(conn)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    _, store, scope = _open_store(repo, tmp_path / "store")
    with store:
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        # Verify cross-file call edge exists: symbol:api.py::reserve -> symbol:db.py::add_pending
        edge = store.conn.execute(
            "SELECT * FROM dep WHERE scope_id = ? AND dependent = 'symbol:api.py::reserve' "
            "AND dependency = 'symbol:db.py::add_pending' AND role = 'calls'",
            (scope.id,),
        ).fetchone()
        assert edge is not None, "Cross-file call edge api.py::reserve -> db.py::add_pending missing!"

        # Bind rule to api.py::reserve; editing db.py MUST affect/invalidate it!
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt08_1", "op": "record",
                "claim_id": "api.cap", "expected_version": 0, "kind": "rule",
                "wording": "Reserve must not exceed capacity.",
                "symbols": ["api.py::reserve"],
            },
            repo_root=repo, direct_user=True,
        )
        (repo / "db.py").write_text(
            "def add_pending(conn):\n"
            "    conn.execute('UPDATE pool SET pending = pending + 9')\n",
            encoding="utf-8",
        )
        inv = worker.on_paths_changed(store, scope, repo, ["db.py"])
        assert "api.cap@1" in inv["affected_claims"], f"Editing callee db.py failed to affect api.cap! {inv}"


# ── RT09: Reverting a dirty indexed file back to clean HEAD must be detected! ──


def test_rt09_reconcile_detects_git_restore_of_dirty_indexed_file(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    # Committed HEAD has the BUGGY implementation!
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    return confirmed, pending + 1\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "buggy head")

    # Developer fixes it in working tree (dirty, uncommitted) and runs init + check -> PASSES!
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed + pending < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    settings = config.load_settings(store_dir=tmp_path / "store", java_path=java_path, tla_jar=tla_jar)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt09_1", "op": "record",
                "claim_id": "booking.cap", "expected_version": 0, "kind": "rule",
                "wording": "Confirmed + pending <= capacity.",
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "symbols": ["booking.py::hold"], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(store, scope, repo, settings, claim_id="booking.cap", wait=True)
        assert res["status"] == "complete"

        # Now someone runs `git checkout -- booking.py` reverting back to the BUGGY clean HEAD!
        _git(repo, "checkout", "--", "booking.py")
        # git status is now EMPTY and HEAD is UNCHANGED!
        rec = worker.reconcile_scope_freshness(store, scope, repo, settings=settings)
        assert rec["reconciled"] is True, f"Failed to detect git checkout revert of dirty file! {rec}"
        assert "booking.py" in rec["drifted_paths"]
        scope = store.get_scope(scope.id)
        ctx = context.query_context(store, scope, repo_root=repo, file_path="booking.py")
        ms = ctx["items"][0]["model_status"]
        assert not (ms and ms.get("current") and ms.get("verdict") == "complete"), (
            f"Stale complete verdict survived git checkout revert to buggy HEAD! {ms}"
        )


# ── RT10: Dispute resolution & retirement must not orphan disputes or target wrong version ──


def test_rt10_dispute_resolution_and_retirement_integrity(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "app.py").write_text("def f(x): return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    _, store, scope = _open_store(repo, tmp_path / "store")
    with store:
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt10_1", "op": "record",
                "claim_id": "app.rule", "expected_version": 0, "kind": "rule",
                "wording": "Original founder rule.", "symbols": ["app.py::f"],
            },
            repo_root=repo, direct_user=True,
        )
        # Conflicting proposal creates v2 (disputed) alongside v1 (active)
        r_disp = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt10_2", "op": "record",
                "claim_id": "app.rule", "expected_version": 0, "kind": "rule",
                "wording": "Conflicting agent rule.", "symbols": ["app.py::f"],
            },
            repo_root=repo, direct_user=False,
        )
        assert r_disp["state"] == "disputed"

        # User resolves dispute with op="correct" (v3 active) -> must resolve conflict_pair & retire disputed v2!
        r_corr = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt10_3", "op": "correct",
                "claim_id": "app.rule", "expected_version": 1, "kind": "rule",
                "wording": "Resolved founder rule v3.", "symbols": ["app.py::f"],
            },
            repo_root=repo, direct_user=True,
        )
        assert r_corr["state"] == "active"
        open_conflicts = store.conn.execute(
            "SELECT COUNT(*) FROM conflict_pair WHERE scope_id = ? AND resolved = 0", (scope.id,)
        ).fetchone()[0]
        assert open_conflicts == 0, "Resolved dispute left conflict_pair open!"
        live_disputed = store.conn.execute(
            "SELECT COUNT(*) FROM active WHERE scope_id = ? AND claim_id = 'app.rule' AND state = 'disputed'",
            (scope.id,),
        ).fetchone()[0]
        assert live_disputed == 0, "Resolved dispute left old disputed version live!"

        # Now add a new disputed v4 and test retiring active v3 cleanly by expected_version=3!
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt10_4", "op": "record",
                "claim_id": "app.rule", "expected_version": 0, "kind": "rule",
                "wording": "Another conflict v4.", "symbols": ["app.py::f"],
            },
            repo_root=repo, direct_user=False,
        )
        r_ret = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "rt10_5", "op": "retire",
                "claim_id": "app.rule", "expected_version": 3,
                "reason": "Retiring active v3",
            },
            repo_root=repo, direct_user=True,
        )
        assert r_ret["version"] == 3 and r_ret["state"] == "retired"


# ── RT11: V1 migration into an existing live V2 store must NEVER wipe concurrent V2 writes ──


def test_rt11_migration_preserves_concurrent_v2_writes_without_db_overwrite(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "app.py").write_text("def f(x): return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    # Create minimal V1 DB
    v1_db = tmp_path / "v1.db"
    c1 = sqlite3.connect(str(v1_db))
    c1.execute(
        "CREATE TABLE memory (id TEXT PRIMARY KEY, kind TEXT, text TEXT, status TEXT, "
        "protected INTEGER, branch TEXT, created REAL, files TEXT, symbols TEXT)"
    )
    c1.execute(
        "INSERT INTO memory VALUES ('m1', 'decision', 'Legacy V1 rule.', 'active', 1, 'main', 1700000000.0, '[\"app.py\"]', '[]')"
    )
    c1.commit()
    c1.close()

    # Initialize an existing live V2 DB with claim C_EXISTING
    v2_db = tmp_path / "v2.db"
    with V2Store(v2_db, repo_root=repo) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        claims.apply_record(
            st, sc,
            {
                "contract": 1, "event_id": "pre1", "op": "record",
                "claim_id": "c.existing", "expected_version": 0, "kind": "rule",
                "wording": "Pre-existing V2 rule.", "symbols": ["app.py::f"],
            },
            repo_root=repo, direct_user=True,
        )

    # Inject a concurrent V2 write right after preview_v1 runs (simulating another process writing during migration!)
    orig_preview = migrate.preview_v1
    injected = {"done": False}

    def _hooked_preview(path: Path):
        res = orig_preview(path)
        if not injected["done"]:
            injected["done"] = True
            with V2Store(v2_db, repo_root=repo) as live_st:
                sc = live_st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
                claims.apply_record(
                    live_st, sc,
                    {
                        "contract": 1, "event_id": "conc1", "op": "record",
                        "claim_id": "c.concurrent", "expected_version": 0, "kind": "rule",
                        "wording": "Concurrent V2 rule written during migration.", "symbols": ["app.py::f"],
                    },
                    repo_root=repo, direct_user=True,
                )
        return res

    monkeypatch.setattr(migrate, "preview_v1", _hooked_preview)

    # Also test injection DURING the staging phase (after _consistent_readonly_snapshot)!
    orig_snap = migrate._consistent_readonly_snapshot
    injected2 = {"done": False}

    def _hooked_snap(v1p: Path, dst: Path):
        orig_snap(v1p, dst)
        if not injected2["done"] and "omni-v2-migrate-" in str(dst):
            injected2["done"] = True
            with V2Store(v2_db, repo_root=repo) as live_st:
                sc = live_st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
                claims.apply_record(
                    live_st, sc,
                    {
                        "contract": 1, "event_id": "conc2", "op": "record",
                        "claim_id": "c.mid_migration", "expected_version": 0, "kind": "rule",
                        "wording": "Mid-migration V2 rule MUST NOT be wiped by backup!", "symbols": ["app.py::f"],
                    },
                    repo_root=repo, direct_user=True,
                )

    monkeypatch.setattr(migrate, "_consistent_readonly_snapshot", _hooked_snap)

    migrate.import_v1_store(v2_db, v1_db, repo, dry_run=False)

    with V2Store(v2_db, repo_root=repo) as verify_st:
        ids = {r[0] for r in verify_st.conn.execute("SELECT id FROM claim").fetchall()}
        assert "c.existing" in ids
        assert "c.concurrent" in ids
        assert "c.mid_migration" in ids, f"Mid-migration concurrent write was SILENTLY WIPED! Present: {ids}"


# ── RT12: Hook delivery must surface overflow cursors & never silently swallow reconciliation errors ──


def test_rt12_hook_delivery_surfaces_overflow_and_reconciliation_errors(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "app.py").write_text("def f(x): return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    _, store, scope = _open_store(repo, tmp_path / "store")
    with store:
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        for i in range(7):
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"rt12_{i}", "op": "record",
                    "claim_id": f"app.r{i}", "expected_version": 0, "kind": "rule",
                    "wording": f"Mandatory founder rule number {i} for app.py::f.",
                    "symbols": ["app.py::f"],
                },
                repo_root=repo, direct_user=True,
            )
        ev = adapter.decode_claude_payload("PreToolUse", {"tool_name": "Edit", "tool_input": {"file_path": "app.py"}})
        out = adapter.process_host_event(store, scope, repo, ev)
        rendered = adapter._render_host_additional_context(out)
        assert "--cursor" in rendered or "overflow" in rendered.lower(), (
            f"Hook additionalContext silently hid 2 overflowed mandatory rules! Rendered:\n{rendered}"
        )

        # Reconciliation failure during pre_edit must NOT be silently swallowed with zero gap!
        def _boom(*a, **kw):
            raise RuntimeError("simulated lock error")

        monkeypatch.setattr(worker, "reconcile_scope_freshness", _boom)
        ev2 = adapter.decode_claude_payload(
            "PreToolUse", {"session_id": "s2", "tool_name": "Edit", "tool_input": {"file_path": "app.py"}}
        )
        out2 = adapter.process_host_event(store, scope, repo, ev2)
        gaps = out2["blocks"][0]["context"]["gaps"]
        assert any("freshness" in g or "reconcil" in g for g in gaps), (
            f"Pre-edit silently swallowed freshness reconciliation error! gaps={gaps}"
        )
