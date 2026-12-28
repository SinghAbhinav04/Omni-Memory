"""Tests for advanced AST synthesis (early-return, multi-stmt, stateful class methods),
2x2 combined model+property comparison, focused TLA+ wrapper, modeling briefs, and
critical Spec Compliance Audit regression guards."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from omni_memory import checks, claims, config, context, gitmeta, index, model, tla, worker
from omni_memory.store import V2Store, store_path_for_repo

TOOLS_DIR = Path("/Users/entity/.gemini/antigravity-cli/brain/bbefb667-d86f-4ace-b14e-75fe77e78676/scratch/tools")
JAVA_BIN = TOOLS_DIR / "jdk-21.0.13.1+2-jre" / "Contents" / "Home" / "bin" / "java"
TLA_JAR = TOOLS_DIR / "tla2tools.jar"


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_repo(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q")
    _git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(root, "config", "user.email", "dev@example.com")
    _git(root, "config", "user.name", "Dev")


def test_early_return_guard_clause_and_multi_stmt_and_class_method_synthesis(tmp_path: Path):
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo = tmp_path / "adv_repo"
    _init_repo(repo)
    (repo / "early.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed >= capacity:\n"
        "        return confirmed, pending\n"
        "    pending = pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    (repo / "pool_cls.py").write_text(
        "class SeatPool:\n"
        "    def hold(self):\n"
        "        if self.confirmed < self.capacity:\n"
        "            self.pending += 1\n"
        "    def confirm(self):\n"
        "        if self.pending > 0:\n"
        "            self.confirmed += 1\n"
        "            self.pending -= 1\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")

    settings = config.load_settings(store_dir=tmp_path / "st", java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(st, sc, repo)
        sc = st.get_scope(sc.id)

        # 1. Early-return + multi-stmt body -> synthesizes inverted guard & pending+1, catches 2-Hold bug via real TLC!
        claims.apply_record(
            st, sc,
            {
                "contract": 1, "event_id": "adv.early", "claim_id": "early.cap", "expected_version": 0,
                "kind": "rule", "wording": "confirmed + pending <= capacity",
                "symbols": ["early.py::hold"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        ir_e = model.synthesize_ir_for_claim(st, sc, "early.cap", 1, repo_root=repo)
        assert ir_e["actions"][0]["guard"] == ["not", ["ge", "confirmed", "capacity"]]
        res_e = checks.run_compiled_check(tla.compile_ir(ir_e), settings)
        assert res_e["verdict"] == "counterexample"

        # 2. Stateful class method (`self.confirmed`, `self.pending`, `self.capacity`) -> catches 2-Hold bug via real TLC!
        claims.apply_record(
            st, sc,
            {
                "contract": 1, "event_id": "adv.cls", "claim_id": "cls.cap", "expected_version": 0,
                "kind": "rule", "wording": "confirmed + pending <= capacity",
                "symbols": ["pool_cls.py::SeatPool.hold", "pool_cls.py::SeatPool.confirm"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        ir_c = model.synthesize_ir_for_claim(st, sc, "cls.cap", 1, repo_root=repo)
        res_c = checks.run_compiled_check(tla.compile_ir(ir_c), settings)
        assert res_c["verdict"] == "counterexample"


def test_combined_2x2_model_property_comparison_and_focused_wrapper():
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    settings = config.load_settings(java_path=JAVA_BIN, tla_jar=TLA_JAR)

    old_ir = {
        "ir_version": 1, "module": "Pool", "constants": {"capacity": 1},
        "variables": {"confirmed": [0, 2], "pending": [0, 2]},
        "init": {"confirmed": 0, "pending": 0},
        "actions": [
            {"name": "Hold", "binding": "p.py::hold", "guard": ["lt", "confirmed", "capacity"],
             "updates": {"pending": ["add", "pending", 1]}, "frame": ["confirmed"]},
            {"name": "Confirm", "binding": "p.py::confirm", "guard": ["gt", "pending", 0],
             "updates": {"confirmed": ["add", "confirmed", 1], "pending": ["sub", "pending", 1]}, "frame": []},
        ],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "p.cap", "version": 1, "name": "OldProp", "expr": ["le", "confirmed", "capacity"]}],
    }
    new_ir = {
        **old_ir,
        "actions": [
            {"name": "Hold", "binding": "p.py::hold", "guard": ["lt", ["add", "confirmed", "pending"], "capacity"],
             "updates": {"pending": ["add", "pending", 1]}, "frame": ["confirmed"]},
            old_ir["actions"][1],
        ],
    }
    old_prop = {"claim_id": "p.cap", "version": 1, "name": "ConfirmedOnly", "expr": ["le", "confirmed", "capacity"]}
    new_prop = {"claim_id": "p.cap", "version": 2, "name": "IncludingPending", "expr": ["le", ["add", "confirmed", "pending"], "capacity"]}

    cmp_res = model.compare_model_and_property_change(old_ir, new_ir, old_prop, new_prop, settings)
    assert cmp_res["comparable"] is True
    assert cmp_res["matrix"]["old_model_new_prop"]["verdict"] == "counterexample"
    assert cmp_res["matrix"]["new_model_new_prop"]["verdict"] == "complete"

    # Incomparable bounds detected cleanly
    diff_bounds_ir = {**new_ir, "search": {"max_successful_actions": 4}}
    incomp = model.compare_model_and_property_change(old_ir, diff_bounds_ir, old_prop, new_prop, settings)
    assert incomp["comparable"] is False
    assert incomp["reason"] == "incomparable_scopes"

    # Focused wrapper emits thin EXTENDS module without duplicating action bodies
    base = tla.compile_ir(new_ir)
    wrapped = tla.compile_focused_wrapper(base, new_ir, ["Hold"], ["Confirm assumed inert"])
    assert "EXTENDS Pool" in wrapped["wrapper_tla"]
    assert "Hold == " not in wrapped["wrapper_tla"]  # no duplicated action body!
    assert wrapped["omitted_actions"] == ["Confirm"]


def test_audit_security_guards_canaries_injection_and_inferred_cannot_replace_user_rule(tmp_path: Path):
    # 1. Audit #1: Malicious canary & newline comment injection strictly rejected!
    evil_canary = {
        "ir_version": 1, "module": "Safe", "constants": {"c": ["enum", "bad\"\nEvil == TRUE"]},
        "variables": {"x": [0, 1]}, "init": {"x": 0},
        "actions": [{"name": "A", "binding": "a.py::a", "guard": True, "updates": {"x": 1}, "frame": []}],
        "search": {"max_successful_actions": 1},
        "properties": [{"claim_id": "c", "version": 1, "name": "P", "expr": ["le", "x", 1]}],
    }
    with pytest.raises(model.IRValidationError):
        model.validate_ir(evil_canary)

    evil_canary2 = {
        **evil_canary,
        "constants": {},
        "canaries": [{"name": "C1", "expr": "TRUE \\/ EvilOp"}],
    }
    with pytest.raises(model.IRValidationError):
        model.validate_ir(evil_canary2)

    # 2. Audit #3: Unauthenticated inferred observation CANNOT retire/replace an active user_stated rule!
    repo = tmp_path / "sec_repo"
    _init_repo(repo)
    (repo / "a.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    settings = config.load_settings(store_dir=tmp_path / "sec_st")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        claims.apply_record(
            st, sc,
            {"contract": 1, "event_id": "u1", "claim_id": "r.1", "expected_version": 0,
             "kind": "rule", "wording": "User rule must survive.", "symbols": ["a.py::f"]},
            repo_root=repo, direct_user=True,
        )
        # Unauthenticated agent tries to overwrite with kind=observation and matching expected_version=1!
        r_att = claims.apply_record(
            st, sc,
            {"contract": 1, "event_id": "a1", "claim_id": "r.1", "expected_version": 1,
             "kind": "observation", "wording": "Agent tries to hijack r.1", "symbols": ["a.py::f"]},
            repo_root=repo, direct_user=False,
        )
        assert r_att["state"] == "disputed"
        assert "inferred_cannot_replace_user_or_pinned_claim" in r_att["warnings"]
        # v1 MUST remain active!
        v1 = st.conn.execute(
            "SELECT state FROM active WHERE scope_id = ? AND claim_id = 'r.1' AND version = 1",
            (sc.id,),
        ).fetchone()
        assert v1["state"] == "active"
