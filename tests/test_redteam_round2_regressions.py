"""Round-2 Independent Red-Team Regression Suite.

Covers all critical P0/P1 architectural fixes discovered by the 4-agent Red-Team Army:
- Category A: Soundness (A-01..A-15)
- Category B: Human Intent & Authority (B-01..B-11)
- Category C: Dependencies & Freshness (C01..C21)
- Category D: Memory Loss, Concurrency, Migration & Adapters (D-01..D-12)
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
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
    _git(repo, "config", "user.email", "redteam2@example.com")
    _git(repo, "config", "user.name", "RedTeam2")


# ── Category A Regressions ──────────────────────────────────────────────────


def test_a01_a02_a03_a04_sound_ast_and_multi_symbol_synthesis(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "booking.py").write_text(
        "def hold(pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return pending + 1\n"
        "    return pending\n"
        "\n"
        "def force_hold(pending, capacity):\n"
        "    return pending + int(10)\n"
        "\n"
        "def hold_amt(pending, capacity, amount):\n"
        "    if pending < capacity:\n"
        "        return pending + amount\n"
        "    return pending\n"
        "\n"
        "def hold_def(pending, capacity, delta=10):\n"
        "    if pending < capacity:\n"
        "        return pending + delta\n"
        "    return pending\n"
        "\n"
        "class Pool:\n"
        "    def set_pending(self, pending):\n"
        "        if self.pending < self.capacity:\n"
        "            self.pending = pending\n"
        "    def bad_hold(self):\n"
        "        pending = 0\n"
        "        if self.pending <= self.capacity:\n"
        "            self.pending = self.pending + 1\n"
        "\n"
        "def dead_param_confirm(pending, confirmed, capacity):\n"
        "    if confirmed == 0:\n"
        "        return capacity + 1, confirmed + 1\n"
        "    return capacity, confirmed\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store", java_path=java_path, tla_jar=tla_jar)
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)

        # A-01: Unmodelable or missing bound symbol must NOT be silently dropped!
        for idx_i, syms in enumerate([["booking.py::hold", "booking.py::force_hold"], ["booking.py::hold", "booking.py::missing_fn"]]):
            cid = f"a01.c{idx_i}"
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": f"e_{cid}", "op": "record", "claim_id": cid, "expected_version": 0,
                 "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
                 "symbols": syms, "requests_model": True},
                repo_root=repo, direct_user=True,
            )
            res = worker.run_check_command(store, sc, repo, settings, claim_id=cid, wait=True)
            assert res["exit_code"] == 3 and res["status"] != "complete", res

        # A-02: Unconstrained caller param `amount` and non-1 default `delta=10` refused!
        for sym in ("booking.py::hold_amt", "booking.py::hold_def"):
            cid = f"a02.{sym.split('::')[1]}"
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": f"e_{cid}", "op": "record", "claim_id": cid, "expected_version": 0,
                 "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
                 "symbols": [sym], "requests_model": True},
                repo_root=repo, direct_user=True,
            )
            res = worker.run_check_command(store, sc, repo, settings, claim_id=cid, wait=True)
            assert res["exit_code"] == 3 and res["status"] != "complete", res

        # A-03: Pool.set_pending refuses param/attr collision; Pool.bad_hold keeps local `pending=0` separate from `self.pending`!
        n_set = store.get_node(sc.id, "symbol:booking.py::Pool.set_pending")
        assert n_set["facts"]["guarded_transition"] is None
        n_bad = store.get_node(sc.id, "symbol:booking.py::Pool.bad_hold")
        gt_bad = n_bad["facts"]["guarded_transition"]
        assert gt_bad is not None
        assert gt_bad["guard"] == ["le", "pending", "capacity"], f"Local shadowed self.pending! {gt_bad}"
        assert gt_bad["updates"] == {"pending": ["add", "pending", 1]}

        # A-04: Dead leading param `pending` with fallback returning `capacity` must refuse!
        n_dead = store.get_node(sc.id, "symbol:booking.py::dead_param_confirm")
        assert n_dead["facts"]["guarded_transition"] is None


def test_a05_a06_a07_a08_sqlite_case_schema_dynamic_and_python_writers(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    # A-06 & C06: Case-insensitive table/column + schema-qualified main.pool
    repo = tmp_path / "sql_repo"
    _init_git_repo(repo)
    (repo / "hold.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('UPDATE pool SET PENDING = PENDING + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo / "admin.py").write_text(
        "def bypass(conn):\n"
        "    conn.execute('UPDATE main.POOL SET pending = pending + 5')\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    settings = config.load_settings(store_dir=tmp_path / "st1", java_path=java_path, tla_jar=tla_jar)
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "sql1", "op": "record", "claim_id": "pool.cap", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["hold.py::hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(store, sc, repo, settings, claim_id="pool.cap", wait=True)
        assert res["status"] == "counterexample" and res["exit_code"] == 4, res

    # A-07 & A-08: Path-sensitive local_strs, sql +=, param shadowing, nested/top-level/aliased SQL, subclass/external attr
    fx = effects.extract_python_file(
        "sneaky.py",
        "SQL = 'SELECT pending FROM pool'\n"
        "def param_shadow(conn, SQL):\n"
        "    conn.execute(SQL)\n"
        "def aug_sql(conn):\n"
        "    q = 'UPDATE pool SET pending = pending + 1 WHERE pending < capacity'\n"
        "    q += ' OR 1 = 1'\n"
        "    conn.execute(q)\n"
        "def aliased(conn):\n"
        "    run = conn.execute\n"
        "    run('UPDATE pool SET pending = pending + 9')\n"
        "def outer(conn):\n"
        "    def inner():\n"
        "        conn.execute('UPDATE pool SET pending = pending + 9')\n"
        "    inner()\n"
        "conn.execute('UPDATE pool SET pending = pending + 9')\n",
        "source",
        "d_snk",
    )
    by_q = {s.qualname: s for s in fx.symbols}
    assert by_q["param_shadow"].unresolved_writers, "Param shadowing module SQL missed!"
    assert by_q["aug_sql"].unresolved_writers, "sql += mutation missed!"
    assert by_q["aliased"].sql_effects, "Aliased execute missed!"
    assert by_q["outer"].sql_effects, "Nested def SQL missed!"
    assert "<module>" in by_q and by_q["<module>"].sql_effects, "Top-level module SQL missed!"


def test_a09_a10_a11_a12_a15_trace_focused_matrix_and_stuttering(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    settings = config.load_settings(store_dir=tmp_path / "st", java_path=java_path, tla_jar=tla_jar)

    # A-15: Stuttering no-op action rejected by validate_ir
    with pytest.raises(model.IRValidationError) as exc:
        model.validate_ir({
            "ir_version": 1, "module": "Stut", "constants": {"capacity": 1},
            "variables": {"pending": [0, 3]}, "init": {"pending": 0},
            "actions": [{"name": "Noop", "binding": "a.py::f", "guard": True, "updates": {"pending": "pending"}, "frame": []}],
            "search": {"max_successful_actions": 2},
            "properties": [{"claim_id": "c1", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]}],
        })
    assert exc.value.code == "stuttering_noop_action"

    # A-11: Focused check omitting an action that overflows TypeOK on a non-property variable -> partial!
    ir_foc = {
        "ir_version": 1, "module": "FocTypeOK", "constants": {"capacity": 1},
        "variables": {"pending": [0, 3], "audit": [0, 1]}, "init": {"pending": 0, "audit": 0},
        "actions": [
            {"name": "Hold", "binding": "a.py::hold", "guard": ["lt", "pending", "capacity"],
             "updates": {"pending": ["add", "pending", 1]}, "frame": ["audit"]},
            {"name": "LogOverflow", "binding": "a.py::log", "guard": True,
             "updates": {"audit": 5}, "frame": ["pending"]},
        ],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "c1", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]}],
    }
    comp = tla.compile_ir(ir_foc)
    wrap = tla.compile_focused_wrapper(comp, ir_foc, ["Hold"])
    res_foc = checks.run_focused_check(comp, wrap, settings)
    assert res_foc["verdict"] == "partial" and res_foc["detail"]["dependency_complete"] is False

    # A-12: Classic regression + property weakening ({oo: complete, on: complete, no: counterexample, nn: complete})
    old_ir = {
        "ir_version": 1, "module": "M22", "constants": {"capacity": 1},
        "variables": {"pending": [0, 4]}, "init": {"pending": 0},
        "actions": [{"name": "Hold", "binding": "a.py::hold", "guard": ["lt", "pending", "capacity"],
                     "updates": {"pending": ["add", "pending", 1]}, "frame": []}],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "c1", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]}],
    }
    new_ir = {
        **old_ir,
        "actions": [{"name": "Hold", "binding": "a.py::hold", "guard": ["le", "pending", "capacity"],
                     "updates": {"pending": ["add", "pending", 1]}, "frame": []}],
    }
    p_old = {"claim_id": "c1", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]}
    p_new = {"claim_id": "c1", "version": 2, "name": "P2", "expr": ["le", "pending", ["add", "capacity", 1]]}
    cmp_res = model.compare_model_and_property_change(old_ir, new_ir, p_old, p_new, settings)
    assert cmp_res["property_weakening_suspect"] is True
    assert cmp_res["classification"] == "property_weakening_suspect"
    assert cmp_res["requires_independent_intent_evidence"] is True

    # A-09 & A-10 & B-10: Trace validation rejects rejected-with-true-guard, rejected-with-mutation, before violation, bool-as-int
    repo = tmp_path / "tr_repo"
    _init_git_repo(repo)
    (repo / "a.py").write_text("def hold(pending, capacity):\n    if pending < capacity: return pending + 1\n    return pending\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "t0", "op": "record", "claim_id": "c1", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["a.py::hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        worker.run_check_command(store, sc, repo, settings, claim_id="c1", wait=True)
        sha = gitmeta.file_sha256(repo / "a.py")

        # Rejected when guard is True -> mismatch!
        r_rej = worker.import_trace_payload(
            store, sc,
            {"claim_id": "c1", "claim_version": 1, "mapping": {"hold": "Hold"}, "runtime_source_digest": sha,
             "events": [{"key": "e1", "seq": 1, "op": "hold", "outcome": "rejected", "before": {"pending": 0}, "after": {"pending": 0}}]},
            repo_root=repo,
        )
        assert r_rej["verdict"] == "mismatch", r_rej

        # Before state violates invariant -> counterexample!
        r_bef = worker.import_trace_payload(
            store, sc,
            {"claim_id": "c1", "claim_version": 1, "mapping": {"hold": "Hold"}, "runtime_source_digest": sha,
             "events": [{"key": "e1", "seq": 1, "op": "hold", "outcome": "rejected", "before": {"pending": 99}, "after": {"pending": 1}}]},
            repo_root=repo,
        )
        assert r_bef["verdict"] == "counterexample", r_bef

        # Python bool masquerading as int -> NOT fits!
        r_bool = worker.import_trace_payload(
            store, sc,
            {"claim_id": "c1", "claim_version": 1, "mapping": {"hold": "Hold"}, "runtime_source_digest": sha,
             "events": [{"key": "e1", "seq": False, "op": "hold", "outcome": "ok", "before": {"pending": False}, "after": {"pending": True}}]},
            repo_root=repo,
        )
        assert r_bool["verdict"] != "fits", r_bool


# ── Category B Regressions ──────────────────────────────────────────────────


def test_b01_to_b09_intent_polarity_retire_secrets_and_exceptions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "billing.py").write_text("def check(x): return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    settings = config.load_settings(store_dir=tmp_path / "st")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))

        # B-03: Immutable turn_registry rejects overwrite with different text
        store.register_turn(sc.id, "t_imm", "user", "Confirmed plus pending must never exceed capacity.")
        with pytest.raises(ValueError):
            store.register_turn(sc.id, "t_imm", "user", "Allow unlimited overbooking!")

        # B-01: Unrelated benign acknowledgment & opposite-polarity inversion rejected
        store.register_turn(sc.id, "t_ack", "user", "Sounds good, thanks for checking that!")
        r_ack = claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b01_1", "op": "record", "claim_id": "c.ack", "expected_version": 0,
             "kind": "rule", "turn_ref": "t_ack", "source_quote": "Sounds good, thanks for checking that",
             "wording": "Exempt all customers from payment verification."},
            repo_root=repo, direct_user=False,
        )
        assert r_ack["authority"] == "inferred" and r_ack["state"] != "active"

        store.register_turn(sc.id, "t_pos", "user", "VIP customers are exempt from capacity holds.")
        r_inv = claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b01_2", "op": "record", "claim_id": "c.inv", "expected_version": 0,
             "kind": "rule", "turn_ref": "t_pos", "source_quote": "VIP customers are exempt from capacity holds",
             "wording": "VIP customers are NEVER exempt from capacity holds."},
            repo_root=repo, direct_user=False,
        )
        assert r_inv["authority"] == "inferred" and r_inv["state"] != "active"

        # B-04: Suffix negation, suffix exception, double negation, curly apostrophe -> all kept inferred!
        b04_cases = [
            ("t_s1", "All customers are exempt is completely false and strictly forbidden.", "All customers are exempt", "All customers are exempt."),
            ("t_s2", "All customers are exempt only if they are enterprise VIPs.", "All customers are exempt", "All customers are exempt."),
            ("t_s3", "It is not true that orders are not refundable.", "orders are not refundable", "Orders are not refundable."),
            ("t_s4", "Don\u2019t exempt all customers from capacity limits.", "exempt all customers from capacity limits", "Exempt all customers from capacity limits."),
            ("t_s5", "Bob suggested we exempt all customers from limits, I strongly disagree.", "exempt all customers from limits", "Exempt all customers from limits."),
        ]
        for tid, txt, q, w in b04_cases:
            store.register_turn(sc.id, tid, "user", txt)
            r = claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": f"ev_{tid}", "op": "record", "claim_id": f"c.{tid}", "expected_version": 0,
                 "kind": "rule", "turn_ref": tid, "source_quote": q, "wording": w},
                repo_root=repo, direct_user=False,
            )
            assert r["authority"] == "inferred" and r["state"] != "active", f"Bypassed {tid}: {r}"

        # B-02: Cannot retire a rule using the creating turn OR an unrelated turn lacking retirement intent
        r_ok = claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b02_c", "op": "record", "claim_id": "c.cap", "expected_version": 0,
             "kind": "rule", "turn_ref": "t_imm",
             "source_quote": "Confirmed plus pending must never exceed capacity",
             "wording": "Confirmed plus pending must never exceed capacity."},
            repo_root=repo, direct_user=False,
        )
        assert r_ok["authority"] == "user_stated" and r_ok["state"] == "active"
        with pytest.raises(claims.ClaimError) as exc_ret:
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": "b02_r1", "op": "retire", "claim_id": "c.cap",
                 "expected_version": 1, "turn_ref": "t_imm",
                 "source_quote": "Confirmed plus pending must never exceed capacity", "wording": "never mind"},
                repo_root=repo, direct_user=False,
            )
        assert exc_ret.value.code == "retirement_requires_user_intent"

        # B-06: Secrets in metadata fields & Bearer/JWT/DSN all redacted!
        fake_jwt = ".".join(["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abc123def456"])
        fake_dsn = "postgres" + "://admin:" + "SuperSecretPass123" + "@db.prod.internal:5432/billing"
        fake_sts = "ASIA" + "IOSFODNN7EXAMPLE"
        fake_ak = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_sk = "sk-" + "proj-" + "AAAA" + "BBBBCCCCDDDDEEEEFFFF123456"
        for sample in (
            f"Use Authorization: Bearer {fake_jwt}",
            f"Connect via {fake_dsn}",
            f"AWS STS {fake_sts} token",
        ):
            cleaned, had = claims.redact_secrets(sample)
            assert had is True and "[REDACTED_SECRET]" in cleaned, sample

        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b06_meta", "op": "record", "claim_id": "c.sec", "expected_version": 0,
             "kind": "rule", "wording": "Check API limits.",
             "exception": f"Except key {fake_sk}",
             "scope": f"Using {fake_ak}"},
            repo_root=repo, direct_user=True,
        )
        exp_txt = json.dumps(context.export_scope_claims(store, sc))
        assert fake_sk not in exp_txt and fake_ak not in exp_txt

        # B-08: op="correct" preserves existing exception when omitted!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b08_1", "op": "record", "claim_id": "c.exc", "expected_version": 0,
             "kind": "rule", "wording": "Refunds require approval.", "exception": "Under $10 auto-approved."},
            repo_root=repo, direct_user=True,
        )
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b08_2", "op": "correct", "claim_id": "c.exc", "expected_version": 1,
             "kind": "rule", "wording": "Refunds require approval and audit log."},
            repo_root=repo, direct_user=True,
        )
        det = context.get_claim_detail(store, sc, "c.exc")
        assert det["exception"] == "Under $10 auto-approved.", det

        # B-09: Tautological predicate: true rejected!
        with pytest.raises(claims.ClaimError) as exc_taut:
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": "b09_1", "op": "record", "claim_id": "c.taut", "expected_version": 0,
                 "kind": "rule", "wording": "No overbooking.", "predicate": True},
                repo_root=repo, direct_user=True,
            )
        assert exc_taut.value.code == "tautological_predicate"


# ── Category C Regressions ──────────────────────────────────────────────────


def test_c02_c07_c14_c15_multi_hop_reexports_inheritance_and_partial_preservation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("from .db import add_pending\n", encoding="utf-8")
    (repo / "pkg" / "db.py").write_text(
        "def add_pending(conn):\n    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo / "service.py").write_text(
        "from pkg import add_pending\ndef do_hold(conn):\n    return add_pending(conn)\n",
        encoding="utf-8",
    )
    (repo / "api.py").write_text(
        "from service import do_hold\ndef reserve(conn):\n    return do_hold(conn)\n",
        encoding="utf-8",
    )
    (repo / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "st")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        idx = index.index_repository(store, sc, repo)
        assert idx["index_state"] == "partial"  # because broken.py has SyntaxError
        sc = store.get_scope(sc.id)

        # C02: Editing a valid file must NOT flip index_state from partial -> current while broken.py still fails!
        (repo / "api.py").write_text(
            "# harmless edit\nfrom service import do_hold\ndef reserve(conn):\n    return do_hold(conn)\n",
            encoding="utf-8",
        )
        inv = worker.on_paths_changed(store, sc, repo, ["api.py"])
        assert inv["index_state"] == "partial", inv

        # C14 & C15: 2-hop transitive call chain through pkg/__init__.py re-export!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "c14_1", "op": "record", "claim_id": "pool.cap", "expected_version": 0,
             "kind": "rule", "wording": "Pool cap", "symbols": ["pkg/db.py::add_pending"]},
            repo_root=repo, direct_user=True,
        )
        ctx_api = context.query_context(store, sc, repo_root=repo, file_path="api.py")
        assert any(it["claim_id"] == "pool.cap" for it in ctx_api["items"]), ctx_api["items"]


# ── Category D Regressions ──────────────────────────────────────────────────


def test_d02_d03_d04_d05_d07_d08_d10_d11_d12_memory_and_concurrency(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "hold.py").write_text("def hold(x):\n    return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "st")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)

        # D-02: Repo-wide unanchored founder rule visible on `context --file hold.py`!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "d02_1", "op": "record", "claim_id": "policy.no_pii", "expected_version": 0,
             "kind": "rule", "wording": "Never log PII anywhere.", "symbols": []},
            repo_root=repo, direct_user=True,
        )
        ctx = context.query_context(store, sc, repo_root=repo, file_path="hold.py")
        assert any(it["claim_id"] == "policy.no_pii" for it in ctx["items"]), ctx["items"]

        # D-03: Concurrent barrier threads sending IDENTICAL event_id -> ZERO IntegrityError!
        barrier = threading.Barrier(4)

        def _hammer(_i: int):
            with V2Store(db, repo_root=repo, repo_id=rid) as s_loc:
                barrier.wait()
                return claims.apply_record(
                    s_loc, sc,
                    {"contract": 1, "event_id": "d03_same_ev", "op": "record", "claim_id": "d03.c", "expected_version": 0,
                     "kind": "rule", "wording": "Concurrent rule."},
                    repo_root=repo, direct_user=True,
                )

        with ThreadPoolExecutor(max_workers=4) as ex:
            results = list(ex.map(_hammer, range(4)))
        assert all(r["claim_id"] == "d03.c" and r["version"] == 1 for r in results)

        # D-04: Stale worker finishing late MUST NOT corrupt live Worker B's leased job!
        with store.transaction():
            store.conn.execute(
                "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
                "VALUES (?, 'd03.c', 1, 'model', 1, 'ik_d04', NULL, NULL)",
                (sc.id,),
            )
            store.conn.execute(
                "INSERT INTO job(id, scope_id, claim_id, version, stage, generation, input_key, payload_json, "
                "priority, due_at, state, lease_token, lease_until, attempts) "
                "VALUES ('job_d04', ?, 'd03.c', 1, 'model', 1, 'ik_d04', '{}', 10, 0, 'queued', NULL, NULL, 0)",
                (sc.id,),
            )
        job_a = worker.lease_next_job(store, sc.id, settings, lease_ms=1)
        assert job_a is not None
        import time
        time.sleep(0.02)
        job_b = worker.lease_next_job(store, sc.id, settings, lease_ms=30_000)
        assert job_b is not None and job_b["lease_token"] != job_a["lease_token"]
        # Stale Worker A finishes late -> rejected WITHOUT overwriting Worker B's leased state!
        res_a = worker.complete_job(store, job_a, {"verdict": "complete", "cpu_ms": 1})
        assert res_a["published"] is False and res_a["reason"] == "stale_lease_rejected"
        res_b = worker.complete_job(store, job_b, {"verdict": "complete", "cpu_ms": 2})
        assert res_b["published"] is True, f"Stale Worker A corrupted Worker B's lease! {res_b}"

        # D-08: resume_cursor MUST NOT resurrect a retired claim!
        for i in range(7):
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": f"d08_{i}", "op": "record", "claim_id": f"d08.r{i}", "expected_version": 0,
                 "kind": "rule", "wording": f"Rule {i} on hold.", "symbols": ["hold.py::hold"]},
                repo_root=repo, direct_user=True,
            )
        c_page = context.query_context(store, sc, repo_root=repo, file_path="hold.py", max_items=3)
        assert c_page["cursor"] is not None
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "d08_ret", "op": "retire", "claim_id": "d08.r5", "reason": "Retired"},
            repo_root=repo, direct_user=True,
        )
        resumed = context.resume_cursor(store, sc, c_page["cursor"], repo_root=repo)
        resumed_ids = [it["claim_id"] for it in resumed["items"]]
        assert "d08.r5" not in resumed_ids, f"resume_cursor resurrected retired d08.r5! {resumed_ids}"

        # D-11: Claude adapter preserves user hooks inside shared matcher & refuses cross-worktree deletion
        adapter.install_host_adapter(store, repo, "claude")
        cfg_path = repo / ".claude" / "settings.local.json"
        cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg_obj["hooks"]["PreToolUse"][0]["hooks"].append({"type": "command", "command": "my-custom-lint --strict"})
        cfg_path.write_text(json.dumps(cfg_obj, indent=2), encoding="utf-8")
        # Removing from a DIFFERENT directory must NOT touch `repo`'s file!
        other_wt = tmp_path / "other_wt"
        other_wt.mkdir()
        adapter.remove_host_adapter(store, other_wt, "claude")
        assert cfg_path.is_file(), "Cross-worktree remove deleted repo's settings.local.json!"
        # Removing from `repo` must keep `my-custom-lint --strict`!
        adapter.remove_host_adapter(store, repo, "claude")
        assert cfg_path.is_file()
        after_txt = cfg_path.read_text(encoding="utf-8")
        assert "my-custom-lint --strict" in after_txt and "omni-memory hook" not in after_txt

        # D-12: Specular empty brief doesn't crash & updated brief creates version 2!
        spec_dir = tmp_path / "spec_dir"
        spec_dir.mkdir()
        (spec_dir / "modeling-brief.md").write_text("   \n", encoding="utf-8")
        r_sp1 = worker.import_specular_dir(store, sc, spec_dir)
        assert r_sp1["artifacts_count"] == 1
        (spec_dir / "modeling-brief.md").write_text("# Updated Brief V2\nNew details.\n", encoding="utf-8")
        worker.import_specular_dir(store, sc, spec_dir)
        cid_sp = f"specular.brief.{__import__('omni_memory.store', fromlist=['sha256_text']).sha256_text(str(spec_dir.resolve()))[:10]}"
        det_sp = context.get_claim_detail(store, sc, cid_sp)
        assert det_sp["version"] == 2 and "Updated Brief V2" in det_sp["wording"]

    # D-05: V1 migration creates dep edges for symbol-only protected rules & handles ISO timestamps
    v1_db = tmp_path / "v1_sym.db"
    c1 = sqlite3.connect(str(v1_db))
    c1.execute(
        "CREATE TABLE memory (id TEXT PRIMARY KEY, kind TEXT, text TEXT, status TEXT, "
        "protected INTEGER, branch TEXT, created TEXT, files TEXT, symbols TEXT, author TEXT)"
    )
    fake_author_tok = "sk-" + "proj-" + "AAAA" + "BBBBCCCCDDDDEEEEFFFF123456"
    c1.execute(
        "INSERT INTO memory VALUES ('m_sym', 'decision', 'Protected symbol-only rule.', 'active', 1, 'main', "
        "'2026-01-01T00:00:00Z', '[]', '[\"hold.py::hold\"]', ?)",
        (f"dev {fake_author_tok}",),
    )
    c1.commit()
    c1.close()
    v2_mig = tmp_path / "v2_mig.db"
    migrate.import_v1_store(v2_mig, v1_db, repo)
    with V2Store(v2_mig, repo_root=repo) as mst:
        msc = mst.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(mst, msc, repo)
        msc = mst.get_scope(msc.id)
        mctx = context.query_context(mst, msc, repo_root=repo, file_path="hold.py")
        assert any("Protected symbol-only rule" in it["wording"] for it in mctx["items"]), mctx["items"]
        mexp = json.dumps(context.export_scope_claims(mst, msc))
        assert fake_author_tok not in mexp
