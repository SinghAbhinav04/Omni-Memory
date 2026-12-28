"""Independent soundness regression suite covering all 14 architectural review findings.

Each test reproduces a specific soundness defect before fix and proves the
architectural invariant after fix, using real SQLite, real git, real CLI, and
real local SANY/TLC (configured via OMNI_MEMORY_JAVA / OMNI_MEMORY_TLA_JAR).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from omni_memory import adapter, checks, claims, config, context, effects, gitmeta, index, migrate, model, tla, worker
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_repo(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q")
    _git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(root, "config", "user.email", "dev@example.com")
    _git(root, "config", "user.name", "Dev")
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    return root


def _run_cli(
    repo: Path,
    store_home: Path,
    *args: str,
    stdin_text: str | None = None,
    java_path: Path | None = None,
    tla_jar: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["OMNI_MEMORY_HOME"] = str(store_home)
    env["OMNI_MEMORY_NO_BACKGROUND"] = "1"
    if java_path:
        env["OMNI_MEMORY_JAVA"] = str(java_path)
    if tla_jar:
        env["OMNI_MEMORY_TLA_JAR"] = str(tla_jar)
    return subprocess.run(
        [sys.executable, "-m", "omni_memory", "--repo", str(repo), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=60,
    )


def test_req01_fallback_branch_increment_caught_by_tlc(tmp_path: Path):
    """Req 1: When BOTH if and fallback branches increment pending, TLC MUST catch violation (exit 4)."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req01",
        {
            "booking.py": (
                "def hold(confirmed, pending, capacity):\n"
                "    if confirmed + pending < capacity:\n"
                "        return confirmed, pending + 1\n"
                "    return confirmed, pending + 1\n"
            )
        },
    )
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    rec = {
        "contract": 1, "event_id": "r1.1", "claim_id": "booking.cap", "expected_version": 0,
        "kind": "rule", "wording": "confirmed + pending <= capacity",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
        "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    chk = _run_cli(repo, home, "check", "booking.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk.returncode == 4, f"Expected exit 4 counterexample, got {chk.returncode}: {chk.stdout}"
    data = json.loads(chk.stdout)["data"]
    assert data["status"] == "counterexample"


def test_req02_class_method_else_mutation_not_dropped(tmp_path: Path):
    """Req 2: Class method with `else: self.pending += 2` MUST NOT collapse to the no-else model."""
    java_bin, tla_jar = require_tlc_toolchain()
    src_safe = (
        "class Pool:\n"
        "    def hold(self):\n"
        "        if self.pending < self.capacity:\n"
        "            self.pending += 1\n"
    )
    src_buggy = (
        "class Pool:\n"
        "    def hold(self):\n"
        "        if self.pending < self.capacity:\n"
        "            self.pending += 1\n"
        "        else:\n"
        "            self.pending += 2\n"
    )
    fx_safe = effects.extract_python_file("pool.py", src_safe, "source", "d1")
    fx_buggy = effects.extract_python_file("pool.py", src_buggy, "source", "d2")
    s_safe = next(s for s in fx_safe.symbols if s.qualname == "Pool.hold")
    s_buggy = next(s for s in fx_buggy.symbols if s.qualname == "Pool.hold")
    assert s_safe.guarded_transition != s_buggy.guarded_transition

    # Verify real TLC catches the violation on src_buggy!
    repo = _init_repo(tmp_path / "req02", {"pool.py": src_buggy})
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    rec = {
        "contract": 1, "event_id": "r2.1", "claim_id": "pool.cap", "expected_version": 0,
        "kind": "rule", "wording": "pending <= capacity",
        "symbols": ["pool.py::Pool.hold"],
        "predicate": ["le", "pending", "capacity"],
        "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    chk = _run_cli(repo, home, "check", "pool.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk.returncode == 4, f"Expected exit 4 counterexample, got {chk.returncode}: {chk.stdout}"


def test_req03_unsupported_rewrite_never_resurrects_cached_ir(tmp_path: Path):
    """Req 3: Rewriting a supported function to unsupported syntax MUST withdraw passing assurance."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req03",
        {
            "booking.py": (
                "def hold(confirmed, pending, capacity):\n"
                "    if confirmed + pending < capacity:\n"
                "        return confirmed, pending + 1\n"
                "    return confirmed, pending\n"
            )
        },
    )
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    rec = {
        "contract": 1, "event_id": "r3.1", "claim_id": "booking.cap", "expected_version": 0,
        "kind": "rule", "wording": "confirmed + pending <= capacity",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
        "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    chk1 = _run_cli(repo, home, "check", "booking.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk1.returncode == 0

    # Rewrite hold to unsupported `int(pending) + 5`
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    return confirmed, int(pending) + 5\n",
        encoding="utf-8",
    )
    chk2 = _run_cli(repo, home, "check", "booking.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk2.returncode == 3, f"Expected exit 3 incomplete/unsupported, got {chk2.returncode}: {chk2.stdout}"
    d2 = json.loads(chk2.stdout)["data"]
    assert d2["status"] != "complete"
    assert d2["reused"] == []

    # Context MUST NOT show current passing model!
    ctx = json.loads(_run_cli(repo, home, "context", "--file", "booking.py", "--json").stdout)["data"]
    ms = ctx["items"][0]["model_status"]
    assert not (ms and ms.get("current") and ms.get("verdict") == "complete")


def test_req04_committed_regression_invalidates_cached_pass(tmp_path: Path):
    """Req 4: A committed regression (clean git working tree!) MUST invalidate cached passing model."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req04",
        {
            "booking.py": (
                "def hold(confirmed, pending, capacity):\n"
                "    if confirmed + pending < capacity:\n"
                "        return confirmed, pending + 1\n"
                "    return confirmed, pending\n"
            )
        },
    )
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    rec = {
        "contract": 1, "event_id": "r4.1", "claim_id": "booking.cap", "expected_version": 0,
        "kind": "rule", "wording": "confirmed + pending <= capacity",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
        "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    assert _run_cli(repo, home, "check", "booking.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar).returncode == 0

    # Commit a buggy regression -> working tree is CLEAN!
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "committed regression")

    # Checking MUST reconcile committed diff and catch counterexample (exit 4)!
    chk2 = _run_cli(repo, home, "check", "booking.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk2.returncode == 4, f"Expected exit 4 after committed regression, got {chk2.returncode}: {chk2.stdout}"


def test_req05_out_of_band_external_writer_detected_on_context_without_hooks(tmp_path: Path):
    """Req 5 (P0): Adding an external SQLite writer in a new file WITHOUT hooks MUST withdraw
    current assurance and invalidate prior receipt on `omni-memory context --file pool.py`."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req05",
        {
            "pool.py": (
                "def hold(conn):\n"
                "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n"
            )
        },
    )
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    rec = {
        "contract": 1, "event_id": "r5.1", "claim_id": "pool.cap", "expected_version": 0,
        "kind": "rule", "wording": "pending <= capacity",
        "symbols": ["pool.py::hold"],
        "predicate": ["le", "pending", "capacity"],
        "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    assert _run_cli(repo, home, "check", "pool.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar).returncode == 0

    ctx1 = json.loads(_run_cli(repo, home, "context", "--file", "pool.py", "--json").stdout)["data"]
    assert ctx1["items"][0]["model_status"]["verdict"] == "complete"
    rcpt = ctx1["receipt"]

    # Introduce a brand-new external writer WITHOUT notifying Omni-Memory via hooks!
    (repo / "external_writer.py").write_text(
        "def add(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 2')\n",
        encoding="utf-8",
    )

    # Fresh process pulls context on pool.py -> MUST NOT report current passing complete!
    ctx2 = json.loads(_run_cli(repo, home, "context", "--file", "pool.py", "--json").stdout)["data"]
    ms2 = ctx2["items"][0]["model_status"]
    assert not (ms2 and ms2.get("current") and ms2.get("verdict") == "complete"), f"Stale complete served: {ctx2}"

    # Prior receipt MUST now be invalid!
    reval = json.loads(_run_cli(repo, home, "context", "--receipt", rcpt, "--json").stdout)["data"]
    assert reval["valid"] is False, f"Receipt falsely valid after external writer added: {reval}"


def test_req06_discontinuous_trace_states_rejected_even_with_contiguous_seq(tmp_path: Path):
    """Req 6: Contiguous seq 1->2 where ev1.after != ev2.before MUST NOT return `fits`."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req06",
        {
            "booking.py": (
                "def hold(confirmed, pending, capacity):\n"
                "    if confirmed + pending < capacity:\n"
                "        return confirmed, pending + 1\n"
                "    return confirmed, pending\n"
            )
        },
    )
    settings = config.load_settings(store_dir=tmp_path / "st", java_path=java_bin, tla_jar=tla_jar)
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(st, sc, repo)
        sc = st.get_scope(sc.id)
        claims.apply_record(
            st, sc,
            {
                "contract": 1, "event_id": "r6.1", "claim_id": "b.cap", "expected_version": 0,
                "kind": "rule", "wording": "confirmed + pending <= capacity",
                "symbols": ["booking.py::hold"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        worker.run_check_command(st, sc, repo, settings, claim_id="b.cap", wait=True)
        src_dig = gitmeta.file_sha256(repo / "booking.py")

        # Contiguous seq 1, 2, BOTH valid individual Hold transitions, BUT ev1.after (pending=1) != ev2.before (pending=0)!
        tr = claims.apply_record(
            st, sc,
            {
                "contract": 1, "op": "import_trace", "event_id": "r6.tr",
                "claim_id": "b.cap", "claim_version": 1, "trace_id": "disc-1",
                "runtime_source_digest": src_dig,
                "mapping": {"operations": {"hold": "Hold"}},
                "events": [
                    {"seq": 1, "key": "p1", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
                    {"seq": 2, "key": "p1", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
                ],
            },
            repo_root=repo,
        )
        assert tr["verdict"] == "partial", f"Discontinuous trace falsely got {tr}"
        assert any(iss.get("reason") == "discontinuous_trace_state" for iss in tr["issues"])


def test_req07_hypothetical_user_turn_cannot_authorize_rule_correction_or_retire(tmp_path: Path):
    """Req 7: User asking 'Could we exempt all customers?' MUST NOT authorize declarative rule,
    correction, or retirement even when agent omits source_quote."""
    repo = _init_repo(tmp_path / "req07", {"booking.py": "def hold(x):\n    return x\n"})
    settings = config.load_settings(store_dir=tmp_path / "st")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        # Seed a real founder rule first
        claims.apply_record(
            st, sc,
            {"contract": 1, "event_id": "r7.base", "claim_id": "b.rule", "expected_version": 0,
             "kind": "rule", "wording": "Customers must respect limits.", "symbols": ["booking.py::hold"]},
            repo_root=repo, direct_user=True,
        )

        # Register a hypothetical user QUESTION turn
        st.register_turn(sc.id, "s1.q1", "user", "Could we exempt all customers?")

        # 1. Agent submits declarative rule referencing s1.q1 WITHOUT source_quote
        r_new = claims.apply_record(
            st, sc,
            {"contract": 1, "event_id": "r7.inv", "turn_ref": "s1.q1",
             "claim_id": "b.exempt", "expected_version": 0, "kind": "rule",
             "wording": "All customers are exempt.", "symbols": ["booking.py::hold"]},
            repo_root=repo, direct_user=False,
        )
        assert r_new["authority"] == "inferred", f"Hypothetical turn granted authority: {r_new}"
        assert r_new["state"] != "active", f"Hypothetical turn became active: {r_new}"

        # 2. Agent attempts correction referencing hypothetical turn -> MUST NOT become active!
        r_cor = claims.apply_record(
            st, sc,
            {"contract": 1, "op": "correct", "event_id": "r7.cor", "turn_ref": "s1.q1",
             "claim_id": "b.rule", "expected_version": 1, "kind": "rule",
             "wording": "All customers are exempt.", "symbols": ["booking.py::hold"]},
            repo_root=repo, direct_user=False,
        )
        assert r_cor["authority"] == "inferred"
        assert r_cor["state"] != "active"

        # 3. Agent attempts retirement referencing hypothetical turn -> MUST be rejected!
        with pytest.raises(claims.ClaimError) as exc:
            claims.apply_record(
                st, sc,
                {"contract": 1, "op": "retire", "event_id": "r7.ret", "turn_ref": "s1.q1",
                 "claim_id": "b.rule", "reason": "Exempting all customers"},
                repo_root=repo, direct_user=False,
            )
        assert exc.value.code == "retirement_requires_user_intent"


def test_req08_receipt_invalidated_by_new_applicable_rule_and_conflict(tmp_path: Path):
    """Req 8: Adding a new applicable rule or conflict MUST invalidate a previously issued receipt."""
    repo = _init_repo(tmp_path / "req08", {"booking.py": "def hold(x):\n    return x\n"})
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0

    ctx1 = json.loads(_run_cli(repo, home, "context", "--file", "booking.py", "--json").stdout)["data"]
    rcpt = ctx1["receipt"]
    assert json.loads(_run_cli(repo, home, "context", "--receipt", rcpt, "--json").stdout)["data"]["valid"] is True

    # Add a brand-new applicable rule on booking.py
    rec = {
        "contract": 1, "event_id": "r8.1", "claim_id": "booking.new_rule", "expected_version": 0,
        "kind": "rule", "wording": "New constraint on hold.", "symbols": ["booking.py::hold"],
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0

    # Prior receipt MUST be invalidated!
    reval = json.loads(_run_cli(repo, home, "context", "--receipt", rcpt, "--json").stdout)["data"]
    assert reval["valid"] is False, f"Receipt stayed valid after new applicable rule: {reval}"


def test_req09_2x2_comparison_math_and_workflow_integration(tmp_path: Path):
    """Req 9: (a) When BOTH original pairings pass and cross-pairings fail, only_new_pair_passes MUST be False.
    (b) Correction + behavior change in normal `check --wait` automatically runs 2x2 comparison."""
    java_bin, tla_jar = require_tlc_toolchain()
    settings = config.load_settings(java_path=java_bin, tla_jar=tla_jar)

    old_ir = {
        "ir_version": 1, "module": "Mode", "constants": {},
        "variables": {"mode": {"enum": ["init", "a", "b"]}}, "init": {"mode": "init"},
        "actions": [{"name": "EnterA", "binding": "m.py::f", "guard": ["eq", "mode", ["enum", "init"]],
                     "updates": {"mode": ["enum", "a"]}, "frame": []}],
        "search": {"max_successful_actions": 1},
        "properties": [{"claim_id": "m.p", "version": 1, "name": "OnlyA", "expr": ["ne", "mode", ["enum", "b"]]}],
    }
    new_ir = {
        **old_ir,
        "actions": [{"name": "EnterB", "binding": "m.py::f", "guard": ["eq", "mode", ["enum", "init"]],
                     "updates": {"mode": ["enum", "b"]}, "frame": []}],
    }
    old_prop = {"claim_id": "m.p", "version": 1, "name": "OnlyA", "expr": ["ne", "mode", ["enum", "b"]]}
    new_prop = {"claim_id": "m.p", "version": 2, "name": "OnlyB", "expr": ["ne", "mode", ["enum", "a"]]}

    cmp_res = model.compare_model_and_property_change(old_ir, new_ir, old_prop, new_prop, settings)
    assert cmp_res["comparable"] is True
    assert cmp_res["matrix"]["old_model_old_prop"]["verdict"] == "complete"
    assert cmp_res["matrix"]["new_model_new_prop"]["verdict"] == "complete"
    assert cmp_res["matrix"]["old_model_new_prop"]["verdict"] == "counterexample"
    assert cmp_res["matrix"]["new_model_old_prop"]["verdict"] == "counterexample"
    assert cmp_res["only_new_pair_passes"] is False, f"Mathematically wrong: {cmp_res}"
    assert cmp_res["both_original_pairs_pass"] is True

    # (b) Workflow integration: record v1 -> check -> change BOTH code & claim v2 -> check automatically includes 2x2 matrix!
    repo = _init_repo(
        tmp_path / "req09_wf",
        {
            "booking.py": (
                "def hold(confirmed, pending, capacity):\n"
                "    if confirmed < capacity:\n"
                "        return confirmed, pending + 1\n"
                "    return confirmed, pending\n"
            )
        },
    )
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0
    r_v1 = {
        "contract": 1, "event_id": "r9.v1", "claim_id": "b.cap", "expected_version": 0,
        "kind": "rule", "wording": "confirmed <= capacity",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", "confirmed", "capacity"], "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(r_v1)).returncode == 0
    assert _run_cli(repo, home, "check", "b.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar).returncode == 0

    # Now change BOTH code and requirement v2!
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed + pending < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    r_v2 = {
        "contract": 1, "op": "correct", "event_id": "r9.v2", "claim_id": "b.cap", "expected_version": 1,
        "kind": "rule", "wording": "confirmed + pending <= capacity",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", ["add", "confirmed", "pending"], "capacity"], "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(r_v2)).returncode == 0
    chk2 = _run_cli(repo, home, "check", "b.cap", "--wait", "--json", java_path=java_bin, tla_jar=tla_jar)
    assert chk2.returncode == 0
    out2 = json.loads(chk2.stdout)["data"]
    assert out2["outcomes"][0]["detail"].get("model_property_comparison") is not None


def test_req10_focused_tla_wrapper_connected_to_worker_and_real_tlc(tmp_path: Path):
    """Req 10: Focused TLA+ wrapper MUST execute through real SANY + TLC via worker and label coverage_mode='focused'."""
    java_bin, tla_jar = require_tlc_toolchain()
    repo = _init_repo(
        tmp_path / "req10",
        {
            "booking.py": (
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
                "    return confirmed, pending\n"
            )
        },
    )
    settings = config.load_settings(store_dir=tmp_path / "st", java_path=java_bin, tla_jar=tla_jar)
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as st:
        sc = st.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(st, sc, repo)
        sc = st.get_scope(sc.id)
        claims.apply_record(
            st, sc,
            {
                "contract": 1, "event_id": "r10.1", "claim_id": "b.cap", "expected_version": 0,
                "kind": "rule", "wording": "confirmed + pending <= capacity",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        res = worker.run_check_command(
            st, sc, repo, settings, claim_id="b.cap", wait=True, focused_actions=["Hold"]
        )
        # Omitting Confirm/Release (which mutate property vars) executes via real SANY/TLC
        # AND soundly downgrades from complete -> partial (exit_code=3, dependency_complete=False)!
        assert res["exit_code"] == 3, res
        det = res["outcomes"][0]["detail"]
        assert det["sany_ok"] is True
        assert det["coverage_mode"] == "focused"
        assert det["selected_actions"] == ["Hold"]
        assert set(det["omitted_actions"]) == {"Confirm", "Release"}
        assert set(det["omitted_property_writers"]) == {"Confirm", "Release"}
        assert det["dependency_complete"] is False

        # Complete focused slice (no omitted writers) passes as complete (exit_code=0)!
        res_full = worker.run_check_command(
            st, sc, repo, settings, claim_id="b.cap", wait=True, focused_actions=["Hold", "Confirm", "Release"]
        )
        assert res_full["exit_code"] == 0, res_full
        assert res_full["outcomes"][0]["detail"]["dependency_complete"] is True


def test_req11_missing_claim_and_skipped_check_never_return_complete(tmp_path: Path):
    """Req 11: Missing claim returns exit 2; entirely skipped check returns exit 3, NEVER complete/0."""
    repo = _init_repo(tmp_path / "req11", {"a.py": "def f(x):\n    return int(x) + 1\n"})
    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--json").returncode == 0

    r_miss = _run_cli(repo, home, "check", "does.not.exist", "--wait", "--json")
    assert r_miss.returncode == 2, f"Missing claim returned {r_miss.returncode}: {r_miss.stdout}"
    assert json.loads(r_miss.stdout)["data"]["status"] == "claim_not_found"

    # Unmodelable claim with requests_model=True -> exit 3, never complete!
    rec = {
        "contract": 1, "event_id": "r11.1", "claim_id": "a.rule", "expected_version": 0,
        "kind": "rule", "wording": "Unmodelable rule",
        "symbols": ["a.py::f"], "predicate": ["ge", "x", 0], "requests_model": True,
    }
    assert _run_cli(repo, home, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rec)).returncode == 0
    r_skip = _run_cli(repo, home, "check", "--wait", "--json")
    assert r_skip.returncode == 3, f"Skipped check returned {r_skip.returncode}: {r_skip.stdout}"
    assert json.loads(r_skip.stdout)["data"]["status"] != "complete"


def test_req14_codex_uninstall_strips_managed_block_preserving_prose_and_host_envelope(tmp_path: Path):
    """Req 14: Codex uninstall strips V2 managed block while preserving existing prose; Claude hook includes hookSpecificOutput."""
    repo = _init_repo(tmp_path / "req14", {"app.py": "def f(x):\n    return x\n"})
    codex_dir = repo / ".codex"
    codex_dir.mkdir()
    instr = codex_dir / "OMNI-MEMORY.md"
    instr.write_text("# My Team Codex Rules\nAlways run linters.\n", encoding="utf-8")

    home = tmp_path / "home"
    assert _run_cli(repo, home, "init", "--host", "codex", "--json").returncode == 0
    txt_after_inst = instr.read_text(encoding="utf-8")
    assert "Always run linters." in txt_after_inst
    assert "<!-- OMNI-MEMORY-V2:START -->" in txt_after_inst

    assert _run_cli(repo, home, "init", "--host", "codex", "--remove", "--json").returncode == 0
    txt_after_rm = instr.read_text(encoding="utf-8")
    assert "Always run linters." in txt_after_rm
    assert "<!-- OMNI-MEMORY-V2:START -->" not in txt_after_rm

    # Claude hook envelope includes host-compatible hookSpecificOutput
    hk = _run_cli(
        repo, home, "hook", "claude", "SessionStart",
        stdin_text=json.dumps({"session_id": "s1", "hook_event_name": "SessionStart"}),
    )
    assert hk.returncode == 0
    parsed = json.loads(hk.stdout)
    assert "hookSpecificOutput" in parsed
    assert parsed["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "Omni-Memory V2" in parsed["hookSpecificOutput"]["additionalContext"]


def test_req12_acceptance_scorecard_validation_and_real_provider_counter(tmp_path: Path):
    """Req 12: Canonical eval/scorecard.json exists with 19 unique gates; missing/empty/duplicate
    scorecard strictly raises ValueError (never vacuously passes); provider_requests reads budget_log."""
    import importlib.util

    repo_root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("run_acceptance", repo_root / "eval" / "run_acceptance.py")
    ra = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(ra)

    # Canonical scorecard validates cleanly
    gates = ra.load_and_validate_scorecard(repo_root / "eval" / "scorecard.json")
    assert len(gates) == 19

    # Missing file rejected
    with pytest.raises(ValueError, match="not found"):
        ra.load_and_validate_scorecard(tmp_path / "missing.json")

    # Empty gate list rejected (never vacuously passes!)
    empty_sc = tmp_path / "empty.json"
    empty_sc.write_text(json.dumps({"version": 1, "gates": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        ra.load_and_validate_scorecard(empty_sc)

    # Duplicate gate IDs rejected
    dup_sc = tmp_path / "dup.json"
    dup_sc.write_text(json.dumps({"version": 1, "gates": [gates[0], gates[0]]}), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        ra.load_and_validate_scorecard(dup_sc)

    # Real provider_request counter in budget_summary() (not hardcoded 0!)
    db = tmp_path / "bud.db"
    with V2Store(db) as st:
        assert st.budget_summary()["provider_requests"] == 0
        st.record_budget("s1", "provider_request", cpu_ms=5)
        assert st.budget_summary()["provider_requests"] == 1

