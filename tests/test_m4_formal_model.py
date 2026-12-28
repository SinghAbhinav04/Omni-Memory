"""M4 exit tests: IR validation, deterministic synthesis from source + chat, real SANY/TLC, vacuity & missing-tool fallback."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS_DIR = Path("/Users/entity/.gemini/antigravity-cli/brain/bbefb667-d86f-4ace-b14e-75fe77e78676/scratch/tools")
JAVA_BIN = TOOLS_DIR / "jdk-21.0.13.1+2-jre" / "Contents" / "Home" / "bin" / "java"
TLA_JAR = TOOLS_DIR / "tla2tools.jar"


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def booking_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    # Real source code (exact buggy booking.py behavior — NOT loading example/model.json!)
    (repo / "booking.py").write_text(
        '"""Booking pool state transitions."""\n\n'
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n\n"
        "def confirm(confirmed, pending, capacity):\n"
        "    if pending > 0:\n"
        "        return confirmed + 1, pending - 1\n"
        "    return confirmed, pending\n\n"
        "def release(confirmed, pending, capacity):\n"
        "    if pending > 0:\n"
        "        return confirmed, pending - 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init booking")
    return repo, tmp_path / "store"


def test_ir_validation_rejects_floats_raw_tla_and_unsafe_bindings():
    from omni_memory import model

    with pytest.raises(model.IRValidationError) as e_flt:
        model.parse_strict_json('{"a": 1.5}')
    assert e_flt.value.code == "float_rejected"

    with pytest.raises(model.IRValidationError) as e_dup:
        model.parse_strict_json('{"a": 1, "a": 2}')
    assert e_dup.value.code == "duplicate_key"

    bad_raw_tla = {
        "ir_version": 1,
        "module": "TestMod",
        "constants": {"capacity": 1},
        "variables": {"x": [0, 2]},
        "init": {"x": 0},
        "actions": [{
            "name": "Step",
            "binding": "booking.py::hold",
            "guard": "x < capacity /\\ TRUE",  # raw TLA+ string forbidden!
            "updates": {"x": ["add", "x", 1]},
            "frame": [],
        }],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "c", "version": 1, "name": "P", "expr": ["le", "x", "capacity"]}],
    }
    with pytest.raises(model.IRValidationError) as e_raw:
        model.validate_ir(bad_raw_tla)
    assert e_raw.value.code == "undeclared_identifier"

    # Out-of-root binding rejected
    bad_path = {
        **bad_raw_tla,
        "actions": [{
            "name": "Step",
            "binding": "../../etc/passwd::hold",
            "guard": ["lt", "x", "capacity"],
            "updates": {"x": ["add", "x", 1]},
            "frame": [],
        }],
    }
    with pytest.raises(model.IRValidationError) as e_path:
        model.validate_ir(bad_path)
    assert e_path.value.code == "out_of_root_binding"


def test_booking_synthesized_from_source_and_conversation_real_tlc(booking_repo):
    """Generate model directly from booking.py AST + user rule (NO example/model.json!),
    verify buggy implementation yields 2-Hold counterexample with real SANY/TLC,
    then fix booking.py guard and verify TLC passes with trigger_reachable=True!"""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file(), "Local JRE/tla2tools.jar required for M4 TLC test"
    repo, store_dir = booking_repo

    from omni_memory import checks, claims, config, gitmeta, index, model, tla
    from omni_memory.store import V2Store, store_path_for_repo

    settings = config.load_settings(store_dir=store_dir, java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        # Record founder rule from conversation (preserving buggy source!)
        rec = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "m4.ev.1",
                "claim_id": "booking.capacity",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Pending holds and confirmed bookings together must never exceed capacity.",
                "source_quote": "Pending holds count against capacity too.",
                "scope": "one booking pool, measured in seats",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )
        assert rec["state"] == "active"

        # 1. Synthesize IR automatically from source AST (faithful to buggy guard `confirmed < capacity`!)
        ir_buggy = model.synthesize_ir_for_claim(store, scope, "booking.capacity", 1, repo_root=repo)
        hold_action = next(a for a in ir_buggy["actions"] if a["name"] == "Hold")
        assert hold_action["guard"] == ["lt", "confirmed", "capacity"]  # faithful to buggy source!

        compiled_buggy = tla.compile_ir(ir_buggy)
        res_buggy = checks.run_compiled_check(compiled_buggy, settings)
        assert res_buggy["verdict"] == "counterexample", res_buggy
        assert res_buggy["detail"]["sany_ok"] is True
        assert res_buggy["detail"]["trigger_reachable"] is True
        assert res_buggy["witness"] is not None
        # Final witness state must reach pending = 2, confirmed = 0!
        last_state = res_buggy["witness"]["steps"][-1]["state"]
        assert last_state["pending"] == "2"
        assert last_state["confirmed"] == "0"

        # 2. Repair the implementation in booking.py (keep the SAME requirement v1!)
        (repo / "booking.py").write_text(
            "def hold(confirmed, pending, capacity):\n"
            "    if confirmed + pending < capacity:\n"
            "        return confirmed, pending + 1\n"
            "    return confirmed, pending\n\n"
            "def confirm(confirmed, pending, capacity):\n"
            "    if pending > 0:\n"
            "        return confirmed + 1, pending - 1\n"
            "    return confirmed, pending\n\n"
            "def release(confirmed, pending, capacity):\n"
            "    if pending > 0:\n"
            "        return confirmed, pending - 1\n"
            "    return confirmed, pending\n",
            encoding="utf-8",
        )
        index.index_single_file(store, scope, repo, "booking.py")
        ir_fixed = model.synthesize_ir_for_claim(store, scope, "booking.capacity", 1, repo_root=repo)
        hold_fixed = next(a for a in ir_fixed["actions"] if a["name"] == "Hold")
        assert hold_fixed["guard"] == ["lt", ["add", "confirmed", "pending"], "capacity"]

        compiled_fixed = tla.compile_ir(ir_fixed)
        res_fixed = checks.run_compiled_check(compiled_fixed, settings)
        assert res_fixed["verdict"] == "complete", res_fixed
        assert res_fixed["detail"]["trigger_reachable"] is True
        assert res_fixed["witness"] is None


def test_vacuous_model_detected_and_missing_tool_fallback():
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    from omni_memory import checks, config, tla

    # Model whose only action guard is unsatisfiable (`x < 0` when `x = 0`) -> vacuous!
    vacuous_ir = {
        "ir_version": 1,
        "module": "Vacuous",
        "constants": {},
        "variables": {"x": [0, 2]},
        "init": {"x": 0},
        "actions": [{
            "name": "Impossible",
            "binding": "app.py::impossible",
            "guard": ["lt", "x", 0],
            "updates": {"x": ["add", "x", 1]},
            "frame": [],
        }],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "v.1", "version": 1, "name": "AlwaysOk", "expr": ["le", "x", 2]}],
    }
    compiled = tla.compile_ir(vacuous_ir)

    # With real TLC: classified as partial/vacuous, NOT complete!
    settings_ok = config.load_settings(java_path=JAVA_BIN, tla_jar=TLA_JAR)
    res_vac = checks.run_compiled_check(compiled, settings_ok)
    assert res_vac["verdict"] == "partial"
    assert res_vac["detail"]["trigger_reachable"] is False

    # Missing JAR fallback -> honest unknown/unavailable, never a pass!
    settings_no_jar = config.load_settings(java_path=JAVA_BIN, tla_jar="/nonexistent/tla2tools.jar")
    res_miss = checks.run_compiled_check(compiled, settings_no_jar)
    assert res_miss["verdict"] == "unknown"
    assert res_miss["status"] == "unavailable"
    assert "tla2tools.jar" in res_miss["missing_tools"]
