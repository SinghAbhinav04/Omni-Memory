"""M5 exit tests: rename reuse, hidden writer invalidation, stale-worker race, trace import, Specular import."""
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
def maint_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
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
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    return repo, tmp_path / "store"


def test_harmless_edit_and_rename_reuse_then_guard_change_invalidates_and_stale_worker_rejected(maint_repo):
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo, store_dir = maint_repo

    from omni_memory import claims, config, context, gitmeta, index, worker
    from omni_memory.store import V2Store, store_path_for_repo

    settings = config.load_settings(store_dir=store_dir, java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "m5.rule.1",
                "claim_id": "booking.capacity",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Pending holds and confirmed bookings must never exceed capacity.",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )

        # 1. Initial real TLC check -> passes!
        res1 = worker.run_check_command(store, scope, repo, settings, claim_id="booking.capacity", wait=True)
        assert res1["exit_code"] == 0
        assert res1["outcomes"][0]["verdict"] == "complete"
        orig_pub = store.conn.execute(
            "SELECT published, model_digest FROM target WHERE scope_id = ? AND claim_id = 'booking.capacity' AND stage = 'model'",
            (scope.id,),
        ).fetchone()
        assert orig_pub["published"] is not None

        # 2. Formatting & comment edit -> REUSES cached model result with ZERO TLC re-run!
        (repo / "booking.py").write_text(
            "# Added explanatory comment\n\n"
            "def hold(confirmed, pending, capacity):\n"
            '    """Reserve one seat."""\n'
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
        inv_fmt = worker.on_paths_changed(store, scope, repo, ["booking.py"], settings=settings)
        assert "booking.capacity@1" in inv_fmt["reused_models"]
        assert inv_fmt["queued_jobs"] == []

        # 3. File rename (`booking.py` -> `seat_pool.py`) -> REUSES model identity, rebinds locations!
        (repo / "booking.py").rename(repo / "seat_pool.py")
        inv_ren = worker.on_paths_changed(
            store, scope, repo, ["booking.py", "seat_pool.py"],
            renames=[("booking.py", "seat_pool.py")], settings=settings,
        )
        assert "booking.capacity@1" in inv_ren["reused_models"]
        assert inv_ren["queued_jobs"] == []
        scope = store.get_scope(scope.id)
        ctx_ren = context.query_context(store, scope, repo_root=repo, file_path="seat_pool.py")
        assert ctx_ren["items"][0]["claim_id"] == "booking.capacity"
        assert ctx_ren["items"][0]["model_status"]["verdict"] == "complete"

        # 4. Semantic guard regression (`confirmed < capacity`) -> IMMEDIATELY withdraws published pass & queues job!
        (repo / "seat_pool.py").write_text(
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
        inv_reg = worker.on_paths_changed(store, scope, repo, ["seat_pool.py"], settings=settings)
        assert "booking.capacity@1" in inv_reg["invalidated_claims"]
        assert len(inv_reg["queued_jobs"]) == 1
        t_after = store.conn.execute(
            "SELECT published, generation FROM target WHERE scope_id = ? AND claim_id = 'booking.capacity' AND stage = 'model'",
            (scope.id,),
        ).fetchone()
        assert t_after["published"] is None  # old green pass immediately withdrawn!

        # 5. Simulate stale-worker race! Worker A leases job for generation G,
        #    then a newer edit bumps generation to G+1 BEFORE Worker A finishes!
        leased = worker.lease_next_job(store, scope.id, settings)
        assert leased is not None
        # Newer edit arrives while Worker A is running
        with store.transaction():
            store.conn.execute(
                "UPDATE target SET generation = generation + 1, published = NULL "
                "WHERE scope_id = ? AND claim_id = 'booking.capacity' AND stage = 'model'",
                (scope.id,),
            )
        # Worker A finishes late with a fake "complete" outcome -> MUST be rejected as stale!
        comp = worker.complete_job(store, leased, {"verdict": "complete", "cpu_ms": 100, "detail": {}})
        assert comp["published"] is False
        assert comp["reason"] == "target_generation_or_claim_superseded"
        t_race = store.conn.execute(
            "SELECT published FROM target WHERE scope_id = ? AND claim_id = 'booking.capacity' AND stage = 'model'",
            (scope.id,),
        ).fetchone()
        assert t_race["published"] is None  # stale worker CANNOT poison current target!


def test_hidden_sql_writer_withdraws_current_evidence(tmp_path: Path):
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo = tmp_path / "sql_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    (repo / "pool.py").write_text(
        "def hold_seat(conn):\n"
        "    conn.execute('UPDATE seats SET pending = pending + 1 WHERE confirmed + pending < capacity')\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init sql")

    from omni_memory import claims, config, gitmeta, index, worker
    from omni_memory.store import V2Store, store_path_for_repo

    settings = config.load_settings(store_dir=tmp_path / "store", java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "sql.1",
                "claim_id": "seats.cap",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Confirmed + pending seats must not exceed capacity.",
                "symbols": ["pool.py::hold_seat"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )
        # Note: `confirmed` wasn't mutated in pool.py; add confirm_seat so both vars exist cleanly
        (repo / "pool.py").write_text(
            "def hold_seat(conn):\n"
            "    conn.execute('UPDATE seats SET pending = pending + 1 WHERE confirmed + pending < capacity')\n"
            "def confirm_seat(conn):\n"
            "    conn.execute('UPDATE seats SET confirmed = confirmed + 1, pending = pending - 1 WHERE pending > 0')\n",
            encoding="utf-8",
        )
        index.index_single_file(store, scope, repo, "pool.py", force=True)
        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "sql.2",
                "claim_id": "seats.cap",
                "expected_version": 1,
                "kind": "rule",
                "wording": "Confirmed + pending seats must not exceed capacity.",
                "symbols": ["pool.py::hold_seat", "pool.py::confirm_seat"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )
        r_ok = worker.run_check_command(store, scope, repo, settings, claim_id="seats.cap", wait=True)
        assert r_ok["exit_code"] == 0

        # Add a HIDDEN unguarded writer in a brand-new file `backfill.py` touching `seats`!
        (repo / "backfill.py").write_text(
            "def unguarded_import(conn):\n"
            "    conn.execute('UPDATE seats SET pending = pending + 1')\n",
            encoding="utf-8",
        )
        inv = worker.on_paths_changed(store, scope, repo, ["backfill.py"], settings=settings)
        assert "seats.cap@2" in inv["invalidated_claims"]
        # Re-checking now catches the unguarded writer via real TLC counterexample (exit code 4)!
        r_fail = worker.run_check_command(store, scope, repo, settings, claim_id="seats.cap", wait=True)
        assert r_fail["exit_code"] == 4


def test_trace_import_fits_mismatch_partial_and_specular_readonly_import(maint_repo):
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo, store_dir = maint_repo

    from omni_memory import claims, config, gitmeta, index, worker
    from omni_memory.store import V2Store, store_path_for_repo

    settings = config.load_settings(store_dir=store_dir, java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "tr.1",
                "claim_id": "booking.capacity",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Pending + confirmed <= capacity",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )
        worker.run_check_command(store, scope, repo, settings, claim_id="booking.capacity", wait=True)
        src_digest = gitmeta.file_sha256(repo / "booking.py")

        # 1. Valid contiguous live trace -> `fits`!
        tr_ok = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "op": "import_trace",
                "event_id": "tr.ok",
                "claim_id": "booking.capacity",
                "claim_version": 1,
                "trace_id": "live-run-1",
                "runtime_source_digest": src_digest,
                "mapping": {"operations": {"hold": "Hold", "confirm": "Confirm"}},
                "events": [
                    {"seq": 1, "key": "pool-A", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
                    {"seq": 2, "key": "pool-A", "op": "confirm", "before": {"confirmed": 0, "pending": 1}, "after": {"confirmed": 1, "pending": 0}, "outcome": "ok"},
                ],
            },
            repo_root=repo,
        )
        assert tr_ok["verdict"] == "fits"

        # 2. Trace with sequence gap (1 -> 3) -> `partial` (never invents missing step!)
        tr_gap = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "op": "import_trace",
                "event_id": "tr.gap",
                "claim_id": "booking.capacity",
                "claim_version": 1,
                "trace_id": "gap-run",
                "runtime_source_digest": src_digest,
                "mapping": {"operations": {"hold": "Hold", "confirm": "Confirm"}},
                "events": [
                    {"seq": 1, "key": "pool-A", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
                    {"seq": 3, "key": "pool-A", "op": "confirm", "before": {"confirmed": 0, "pending": 1}, "after": {"confirmed": 1, "pending": 0}, "outcome": "ok"},
                ],
            },
            repo_root=repo,
        )
        assert tr_gap["verdict"] == "partial"

        # 3. Trace showing observed violation -> `counterexample`!
        tr_viol = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "op": "import_trace",
                "event_id": "tr.viol",
                "claim_id": "booking.capacity",
                "claim_version": 1,
                "trace_id": "viol-run",
                "runtime_source_digest": src_digest,
                "mapping": {"operations": {"hold": "Hold"}},
                "events": [
                    {"seq": 1, "key": "pool-A", "op": "hold", "before": {"confirmed": 0, "pending": 1}, "after": {"confirmed": 0, "pending": 2}, "outcome": "ok"},
                ],
            },
            repo_root=repo,
        )
        assert tr_viol["verdict"] == "counterexample"
        assert tr_viol["witness"]["observed_after"]["pending"] == 2

        # 4. Read-only Specular artifact import (with hostile harness/run.sh that MUST NEVER run!)
        spec_dir = repo.parent / "specular_out"
        (spec_dir / "spec").mkdir(parents=True)
        (spec_dir / "harness").mkdir(parents=True)
        (spec_dir / "modeling-brief.md").write_text("# Booking Brief\nCheck pending hold capacity.\n", encoding="utf-8")
        (spec_dir / "spec" / "base.tla").write_text("---- MODULE base ----\n====\n", encoding="utf-8")
        (spec_dir / "spec" / "MC.cfg").write_text("SPECIFICATION Spec\n", encoding="utf-8")
        (spec_dir / "spec" / "instrumentation-spec.md").write_text("Action Hold maps to `booking.py::hold` and `missing.py::foo`.\n", encoding="utf-8")
        (spec_dir / "harness" / "trace-coverage.md").write_text("Real coverage: 2 / 3 actions observed\n", encoding="utf-8")
        (spec_dir / "harness" / "run.sh").write_text("#!/bin/sh\necho PWNED > pwned.txt\n", encoding="utf-8")
        (spec_dir / "ci-verdict.json").write_text(json.dumps({"verdict": "PASS", "run_id": "ci-42"}), encoding="utf-8")

        sp1 = worker.import_specular_dir(store, scope, spec_dir)
        assert sp1["scripts_executed"] == 0
        assert not (spec_dir / "pwned.txt").exists()
        assert sp1["reported_trace_coverage"] == "Real coverage: 2 / 3 actions observed"
        assert any(a["status"] == "resolved" and a["resolved"] == "booking.py" for a in sp1["source_anchors"])
        assert any(a["status"] == "missing_in_current_source" and a["ref"] == "missing.py" for a in sp1["source_anchors"])

        # Idempotent re-import creates 0 new artifacts
        sp2 = worker.import_specular_dir(store, scope, spec_dir)
        assert sp2["imported_new"] == 0

        # Escaping symlink is strictly refused!
        outside = repo.parent / "secret.txt"
        outside.write_text("secret", encoding="utf-8")
        (spec_dir / "spec" / "Trace.tla").symlink_to(outside)
        with pytest.raises(ValueError, match="Refused symlink"):
            worker.import_specular_dir(store, scope, spec_dir)
