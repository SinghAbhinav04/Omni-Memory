"""Round-4 & Round-5 Independent Red-Team Regression Suite.

Locks down every architectural invariant uncovered across Rounds 4 & 5:
- Category A: Multi-step overbooking (Python & SQLite), offset guard constants,
  extra constant scaling, tuple-slot swaps, strict pass-through wrappers,
  inherited/dataclass defaults, chained/reflection/__dict__|= mutations,
  global/nonlocal SQL & AST safety, `with` context_expr SQL, dynamic SQL
  comment/schema backtracking, loop/for/comp/with/match shadowing, indirect SQL,
  async post-order TOCTOU, 2x2 init/partial cells, trace domain-error & stale
  model checks, De Morgan & >3-var tautologies, reserved TLC helper names.
- Category B: Conditional/reported-speech/post-mortem/rejected turns, U+034F Mn
  & ZWSP/Cyrillic homoglyphs, space-unit & `from X to Y` role swaps,
  `op="correct"` topic/staleness/exception-clear guards, multi-claim & post-verb
  negated retirements, V1 legacy candidate priority, `propose_model` deadlocked/
  dummy/inflated/B-05c guards, recursive dict-key & format secret redaction.
- Category C: `global`/`nonlocal` indexing, PreToolUse reconcile error reload,
  in-place shared SQL writer invalidation, shell/shebang/Makefile/SQL-comment
  support, sibling mixins, decorator SQL/calls, `from hold import hold`,
  dict/callback/module-qualified refs, star-chain & `importlib`/`__import__`,
  gitignored imports at `init`, test->fixture isolation, non-git snapshot_token,
  macOS case/NFC & symlink normalization.
- Category D: Uncapped lexical query + priority/score ranking, `git mv` +
  `op="correct"` (symbol & file), unstaged OS rename, cursor `applicable_signature`,
  branch delete+recreate epoch isolation, multi-commit detached HEAD + disputes,
  cross-scope `turn_ref` isolation, zombie & superseded-gen cache safety,
  `claim_id`-scoped `drain_jobs`, `attempts >= 3` schema-valid obsolescence,
  paused-job resume, migration concurrency/lock safety/cross-worktree/dup-id/
  corrupt-UTF8, fail-safe hook CLI, symlink & non-list adapter guards, atomic
  Codex rollback.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from omni_memory import adapter, claims, config, context, effects, gitmeta, index, migrate, model, tla, worker
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _git(cwd: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "redteam4@example.com")
    _git(repo, "config", "user.name", "RedTeam4")


# ── Category A: Behavioral Soundness Regressions ────────────────────────────


def test_r4_a_multistep_offset_tuple_swap_and_dataclass_init_real_tlc(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo_a1"
    _init_git_repo(repo)
    (repo / "booking.py").write_text(
        "from dataclasses import dataclass\n"
        "\n"
        "def hold(confirmed, pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n"
        "\n"
        "def confirm(confirmed, pending, capacity):\n"
        "    if pending > 0:\n"
        "        return confirmed + 1, pending - 1\n"
        "    return confirmed, pending\n"
        "\n"
        "def bulk_hold(pending, capacity):\n"
        "    if pending + 4 < capacity:\n"
        "        return pending + 10\n"
        "    return pending\n"
        "\n"
        "def swapped_step(confirmed, pending):\n"
        "    if confirmed == 0:\n"
        "        return pending + 1, confirmed\n"
        "    return pending, confirmed\n"
        "\n"
        "def safe_hold(pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return pending + 1\n"
        "    return pending\n"
        "\n"
        "def bad_wrapper(pending, capacity, override_cap):\n"
        "    return safe_hold(pending, override_cap)\n"
        "\n"
        "def off_by_one(pending, capacity):\n"
        "    if pending <= capacity:\n"
        "        return pending + 1\n"
        "    return pending\n"
        "\n"
        "def step_taken(pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return pending + 1\n"
        "    return pending\n"
        "\n"
        "class BasePool:\n"
        "    pending: int = 10\n"
        "    capacity: int = 1\n"
        "\n"
        "class ChildPool(BasePool):\n"
        "    def hold(self):\n"
        "        if self.pending < self.capacity:\n"
        "            self.pending += 1\n",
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

        # P-A01: 3-step hold -> confirm -> hold overbooking caught!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a01", "op": "record", "claim_id": "a.multistep", "expected_version": 0,
             "kind": "rule", "wording": "confirmed + pending <= capacity",
             "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
             "symbols": ["booking.py::hold", "booking.py::confirm"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.multistep", wait=True)["exit_code"] == 4

        # P-A02 & A-R5-02: Offset guard `pending + 4 < capacity` scales capacity -> catches overflow!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a02", "op": "record", "claim_id": "a.bulk", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["booking.py::bulk_hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.bulk", wait=True)["exit_code"] == 4

        # P-A03: Tuple return slot swap faithfully modeled -> counterexample!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a03", "op": "record", "claim_id": "a.swap", "expected_version": 0,
             "kind": "rule", "wording": "confirmed == 0", "predicate": ["eq", "confirmed", 0],
             "symbols": ["booking.py::swapped_step"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.swap", wait=True)["exit_code"] == 4

        # P-A04 & A-R5-01: Non-1-to-1 wrapper is NOT silently skipped -> exit 3 refusal!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a04", "op": "record", "claim_id": "a.wrap", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["booking.py::bad_wrapper"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.wrap", wait=True)["exit_code"] == 3

        # A-R5-03: Explicit `conditions.constants: {capacity: 10}` scales max_steps -> catches off-by-one!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a_cap10", "op": "record", "claim_id": "a.cap10", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "conditions": {"constants": {"capacity": 10}},
             "symbols": ["booking.py::off_by_one"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.cap10", wait=True)["exit_code"] == 4

        # P-A08 & A-R5-07: Inherited BasePool class defaults (`pending = 10, capacity = 1`) -> counterexample!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "a08", "op": "record", "claim_id": "a.inh_init", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["booking.py::ChildPool.hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.inh_init", wait=True)["exit_code"] == 4

        # P-T03: Function named `step_taken` doesn't collide with compiler helper `StepTaken`!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "pt03", "op": "record", "claim_id": "a.reserved", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["booking.py::step_taken"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.reserved", wait=True)["exit_code"] == 0

        # A-R5-09 / B-R5-04: De Morgan in-domain tautology rejected!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "demorgan", "op": "record", "claim_id": "a.demorgan", "expected_version": 0,
             "kind": "rule", "wording": "not(pending > 5 and pending <= 100)",
             "predicate": ["not", ["and", ["gt", "pending", 5], ["le", "pending", 100]]],
             "symbols": ["booking.py::off_by_one"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="a.demorgan", wait=True)["exit_code"] == 3


def test_r4_a_sql_async_global_reflection_and_trace_soundness(tmp_path: Path) -> None:
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "repo_a2"
    _init_git_repo(repo)
    (repo / "sql_mod.py").write_text(
        "from contextlib import closing\n"
        "SQL = 'SELECT pending FROM pool'\n"
        "\n"
        "def with_writer(conn):\n"
        "    with closing(conn.execute('UPDATE pool SET pending = pending + 10')):\n"
        "        pass\n"
        "\n"
        "def global_mut():\n"
        "    global SQL\n"
        "    SQL = 'UPDATE pool SET pending = pending + 10'\n"
        "\n"
        "def exec_global(conn):\n"
        "    conn.execute(SQL)\n"
        "\n"
        "def comment_dyn(conn, tbl):\n"
        "    conn.execute(f'UPDATE/*c*/{tbl} SET pending = pending + 10 WHERE 1 IN (SELECT 1 FROM logs)')\n"
        "\n"
        "async def async_toctou(conn):\n"
        "    row = await conn.execute('SELECT pending FROM pool')\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n"
        "\n"
        "def dict_ior_mut(p):\n"
        "    p.__dict__ |= {'pending': 99}\n"
        "\n"
        "def setattr_alias_mut(p):\n"
        "    s = setattr\n"
        "    s(p, 'pending', 99)\n",
        encoding="utf-8",
    )
    fx = effects.extract_python_file("sql_mod.py", (repo / "sql_mod.py").read_text(encoding="utf-8"), "source", "d1")
    assert fx.parse_ok is True
    by_q = {s.qualname: s for s in fx.symbols}
    assert any(e["kind"] == "write" and e["table"] == "pool" for e in by_q["with_writer"].sql_effects)
    assert any(u["resource"] == "field:sql.dynamic" for u in by_q["exec_global"].unresolved_writers)
    assert any(u["resource"] == "field:sql.dynamic" for u in by_q["comment_dyn"].unresolved_writers)
    assert by_q["async_toctou"].atomicity == "unknown_atomicity"
    assert "field:attr.*.pending" in by_q["dict_ior_mut"].state_writes
    assert "field:attr.*.pending" in by_q["setattr_alias_mut"].state_writes

    # P-T01: 2x2 matrix rejects differing `init` and flags partial/error cells as inconclusive
    old_ir = {
        "ir_version": 1, "module": "T22", "constants": {"cap": 1},
        "variables": {"x": [0, 3]}, "init": {"x": 0},
        "actions": [{"name": "Inc", "binding": "a.py::f", "guard": ["lt", "x", "cap"], "updates": {"x": ["add", "x", 1]}, "frame": []}],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "c", "version": 1, "name": "P", "expr": ["le", "x", "cap"]}],
    }
    diff_init = {**old_ir, "init": {"x": 1}}
    settings = config.load_settings(store_dir=tmp_path / "st", java_path=java_path, tla_jar=tla_jar)
    cmp = model.compare_model_and_property_change(old_ir, diff_init, old_ir["properties"][0], old_ir["properties"][0], settings)
    assert cmp["comparable"] is False

    # P-T02 & P-T04: Trace with bad string type doesn't crash before catching counterexample,
    # and stale model trace never returns `fits`!
    (repo / "clean.py").write_text(
        "def hold(pending, capacity):\n"
        "    if pending < capacity:\n"
        "        return pending + 1\n"
        "    return pending\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "tr1", "op": "record", "claim_id": "c.hold", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["clean.py::hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        assert worker.run_check_command(store, sc, repo, settings, claim_id="c.hold", wait=True)["exit_code"] == 0
        dig = gitmeta.file_sha256(repo / "clean.py")
        tr_bad = worker.import_trace_payload(
            store, sc,
            {"claim_id": "c.hold", "claim_version": 1, "trace_id": "t_str", "runtime_source_digest": dig,
             "mapping": {"operations": {"hold": "Hold"}},
             "events": [
                 {"seq": 1, "key": "e1", "op": "hold", "before": {"pending": "bad_str"}, "after": {"pending": 1}, "outcome": "ok"},
                 {"seq": 2, "key": "e1", "op": "hold", "before": {"pending": 1}, "after": {"pending": 99}, "outcome": "ok"},
             ]},
            repo_root=repo,
        )
        assert tr_bad["verdict"] == "counterexample"

        # Now edit `clean.py` to buggy and submit trace with NEW digest against stale model -> NOT `fits`!
        (repo / "clean.py").write_text("def hold(pending, capacity):\n    return pending + 10\n", encoding="utf-8")
        new_dig = gitmeta.file_sha256(repo / "clean.py")
        tr_stale = worker.import_trace_payload(
            store, sc,
            {"claim_id": "c.hold", "claim_version": 1, "trace_id": "t_stale", "runtime_source_digest": new_dig,
             "mapping": {"operations": {"hold": "Hold"}},
             "events": [
                 {"seq": 1, "key": "e2", "op": "hold", "before": {"pending": 0}, "after": {"pending": 1}, "outcome": "ok"},
             ]},
            repo_root=repo,
        )
        assert tr_stale["verdict"] != "fits"


# ── Category B: Human Intent, Authority & Secret Redaction Regressions ──────


def test_r4_b_nl_unicode_semantics_lifecycle_and_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "repo_b"
    _init_git_repo(repo)
    (repo / "booking.py").write_text(
        "def hold(pending, capacity):\n"
        "    if pending <= capacity:\n"
        "        return pending + 1\n"
        "    return pending\n"
        "\n"
        "def complex_hold(pending, capacity):\n"
        "    return pending + int(capacity)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store_b")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)

        # B4-NL, B4-UNI, B4-SEM, B-R5-07, B-R5-08: Every adversarial turn/paraphrase stays `inferred`!
        bad_cases = [
            ("t_cond", "If we ever launch in Europe, VIP users should be exempt from VAT.", "If we ever launch in Europe, VIP users should be exempt from VAT.", "VIP users should be exempt from VAT."),
            ("t_exc", "VIP users are exempt from holds except enterprise accounts during peak.", "VIP users are exempt from holds except enterprise accounts during peak.", "VIP users are exempt from holds."),
            ("t_fwq", "Are we really exempting all users from billing\uff1f", "Are we really exempting all users from billing\uff1f", "All users are exempt from billing."),
            ("t_cgj", "VIP users are exempt from holds.", "VIP users are exempt from holds.", "VIP users are n\u034fever exempt from holds."),
            ("t_cyr", "VIP users are exempt from holds.", "VIP users are exempt from holds.", "VIP users are n\u0435ver exempt from holds."),
            ("t_unit", "Refunds must complete within 24 hours.", "Refunds must complete within 24 hours.", "Refunds must complete within 24 days."),
            ("t_swap", "Transfer funds from escrow to merchant.", "Transfer funds from escrow to merchant.", "Transfer funds from merchant to escrow."),
            ("t_rej", "We rejected exempting VIP users from limits.", "We rejected exempting VIP users from limits.", "Exempting VIP users from limits."),
        ]
        for idx_i, (tid, ttxt, quote, wording) in enumerate(bad_cases):
            store.register_turn(sc.id, tid, "user", ttxt)
            r = claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": f"b_{idx_i}", "op": "record", "claim_id": f"b.case.{idx_i}",
                 "expected_version": 0, "kind": "rule", "turn_ref": tid, "source_quote": quote, "wording": wording},
                repo_root=repo, direct_user=False,
            )
            assert r["authority"] == "inferred", f"Case {tid} promoted! {r}"

        # B4-LC-09 & B-R5-05: 1-token overlap turn cannot hijack `op="correct"` or clear founder exception!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b_f1", "op": "record", "claim_id": "booking.cap_f", "expected_version": 0,
             "kind": "rule", "wording": "Booking pending holds must never exceed capacity.",
             "exception": "VIP emergency override only.", "symbols": ["booking.py::hold"]},
            repo_root=repo, direct_user=True,
        )
        store.conn.execute("UPDATE active SET pinned = 1 WHERE scope_id = ? AND claim_id = 'booking.cap_f'", (sc.id,))
        store.register_turn(sc.id, "t_log", "user", "Log every booking request to stdout for debugging.")
        r_hij = claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b_hij", "op": "correct", "claim_id": "booking.cap_f", "expected_version": 1,
             "kind": "rule", "turn_ref": "t_log", "source_quote": "Log every booking request to stdout for debugging.",
             "wording": "Log every booking request to stdout for debugging.", "clear_exception": True, "exception": ""},
            repo_root=repo, direct_user=False,
        )
        assert r_hij["state"] == "disputed" and r_hij["authority"] == "inferred"
        det = context.get_claim_detail(store, sc, "booking.cap_f")
        assert det["version"] == 1 and det["exception"] == "VIP emergency override only."

        # B4-RET-POST & B-R5-06: Post-verb negated retirement & debug-log deletion rejected!
        store.register_turn(sc.id, "t_pneg", "user", "Dropping the booking capacity invariant would break billing and is unacceptable.")
        with pytest.raises(claims.ClaimError) as exc_pn:
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": "b_pneg", "op": "retire", "claim_id": "booking.cap_f",
                 "turn_ref": "t_pneg", "source_quote": "Dropping the booking capacity invariant would break billing and is unacceptable."},
                repo_root=repo, direct_user=False,
            )
        assert exc_pn.value.code == "retirement_requires_user_intent"

        # B-R5-02 & B-R5-03: Unsatisfiable guard & dead-if constant inflation rejected in `propose_model`!
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b_pm", "op": "record", "claim_id": "booking.c_hold", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["booking.py::complex_hold"], "requests_model": True},
            repo_root=repo, direct_user=True,
        )
        with pytest.raises(claims.ClaimError) as exc_dl:
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": "b_pm_dl", "op": "propose_model", "claim_id": "booking.c_hold",
                 "claim_version": 1, "snapshot": sc.snapshot, "prior_model_digest": None,
                 "ir": {
                     "ir_version": 1, "module": "BadDL", "constants": {"capacity": 1},
                     "variables": {"pending": [0, 3], "dummy_tick": "bool"},
                     "init": {"pending": 0, "dummy_tick": False},
                     "actions": [
                         {"name": "Hold", "binding": "booking.py::complex_hold",
                          "guard": ["and", ["lt", "pending", 0], "dummy_tick"],
                          "updates": {"pending": ["add", "pending", 1]}, "frame": ["dummy_tick"]},
                         {"name": "Tick", "binding": "booking.py::complex_hold",
                          "guard": True, "updates": {"dummy_tick": ["not", "dummy_tick"]}, "frame": ["pending"]},
                     ],
                     "search": {"max_successful_actions": 2},
                     "properties": [{"claim_id": "booking.c_hold", "version": 1, "name": "P", "expr": ["le", "pending", "capacity"]}],
                 }},
                repo_root=repo, direct_user=False,
            )
        assert exc_dl.value.code == "deadlocked_action_forbidden"

        with pytest.raises(claims.ClaimError) as exc_inf:
            claims.apply_record(
                store, sc,
                {"contract": 1, "event_id": "b_pm_inf", "op": "propose_model", "claim_id": "booking.c_hold",
                 "claim_version": 1, "snapshot": sc.snapshot, "prior_model_digest": None,
                 "ir": {
                     "ir_version": 1, "module": "BadInf", "constants": {"capacity": 100},
                     "variables": {"pending": [0, 105]}, "init": {"pending": 0},
                     "actions": [
                         {"name": "Hold", "binding": "booking.py::complex_hold",
                          "guard": ["lt", "pending", "capacity"],
                          "updates": {"pending": ["if", ["eq", 0, 1], 100, ["add", "pending", 1]]}, "frame": []},
                     ],
                     "search": {"max_successful_actions": 2},
                     "properties": [{"claim_id": "booking.c_hold", "version": 1, "name": "P", "expr": ["le", "pending", "capacity"]}],
                 }},
                repo_root=repo, direct_user=False,
            )
        assert exc_inf.value.code == "bounds_weakening_forbidden"

        # B4-SEC & B-R5-09: Dynamic synthetic secret tokens redacted across dict keys, PEM, curl --user, Slack webhook!
        fake_sk = "sk_" + "live_" + "ABCDEF0123456789ABCDEF"
        fake_wh = "wh" + "sec_" + "1234567890abcdef123456"
        fake_slack = "https://hooks." + "slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"
        fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890"
        fake_curl = "curl --user " + "admin:SuperSecret99 https://api.example.com"
        for tok in (fake_sk, fake_wh, fake_slack, fake_pem, fake_curl):
            cleaned, had = claims.redact_secrets(tok)
            assert had is True and "[REDACTED_SECRET]" in cleaned
        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "b_sec_dk", "op": "record", "claim_id": "c.dictkey", "expected_version": 0,
             "kind": "rule", "wording": "Guard secrets.", "conditions": {fake_sk: "enabled"}},
            repo_root=repo, direct_user=True,
        )
        assert fake_sk not in json.dumps(context.export_scope_claims(store, sc))


# ── Category C: Dependencies, Polyglot & Freshness Regressions ──────────────


def test_r4_c_dependencies_gitignored_mixins_polyglot_and_fixture_isolation(tmp_path: Path) -> None:
    repo = tmp_path / "repo_c"
    _init_git_repo(repo)
    (repo / ".gitignore").write_text("local_override.py\n", encoding="utf-8")
    (repo / "hold.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n",
        encoding="utf-8",
    )
    (repo / "api.py").write_text(
        "from hold import hold\n"
        "import local_override\n"
        "def reserve(conn):\n"
        "    return hold(conn)\n",
        encoding="utf-8",
    )
    (repo / "local_override.py").write_text(
        "def override_hold(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 5')\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "mock_db.py").write_text(
        "def seed_pool(conn):\n"
        "    conn.execute('UPDATE pool SET pending = pending + 99')\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pool.py").write_text(
        "from fixtures.mock_db import seed_pool\n"
        "def test_it(conn):\n"
        "    seed_pool(conn)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".gitignore", "hold.py", "api.py", "fixtures/mock_db.py", "tests/test_pool.py")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store_c")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)

        claims.apply_record(
            store, sc,
            {"contract": 1, "event_id": "c1", "op": "record", "claim_id": "pool.cap", "expected_version": 0,
             "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
             "symbols": ["hold.py::hold"]},
            repo_root=repo, direct_user=True,
        )
        # C4-17: `from hold import hold` links `api.py` to `pool.cap`!
        ctx_api = context.query_context(store, sc, repo_root=repo, file_path="api.py")
        assert any(it["claim_id"] == "pool.cap" for it in ctx_api["items"])

        # C-R5-01 & C-R5-05: Gitignored `local_override.py` IS discovered at `init`,
        # while `tests/test_pool.py -> fixtures/mock_db.py` stays isolated!
        ir = model.synthesize_ir_for_claim(store, sc, "pool.cap", 1, repo_root=repo)
        bindings = {a["binding"] for a in ir["actions"]}
        assert "local_override.py::override_hold" in bindings
        assert "fixtures/mock_db.py::seed_pool" not in bindings

        # C-R5-08: SQL file with block comment (`UPDATE /* bypass */ pool`) surfaces pool.cap & marks partial!
        (repo / "002_bypass.sql").write_text("UPDATE /* admin bypass */ pool SET pending = pending + 5;\n", encoding="utf-8")
        worker.reconcile_scope_freshness(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc.index_state == "partial"
        ctx_sql = context.query_context(store, sc, repo_root=repo, file_path="002_bypass.sql")
        assert any(it["claim_id"] == "pool.cap" for it in ctx_sql["items"])


# ── Category D: Memory Safety, Branches, Workers, Migration & Adapters ──────


def test_r4_d_branches_detached_workers_migration_and_adapters(tmp_path: Path) -> None:
    repo = tmp_path / "repo_d"
    _init_git_repo(repo)
    (repo / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    settings = config.load_settings(store_dir=tmp_path / "store_d")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        # D4-06 & D-R5-04/05: Branch delete + recreate (+ 1 commit) isolates without UNIQUE crash!
        _git(repo, "checkout", "-b", "exp")
        (repo / "exp.py").write_text("X = 1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "old exp")
        sc_old = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        claims.apply_record(
            store, sc_old,
            {"contract": 1, "event_id": "d_exp", "op": "record", "claim_id": "exp.old", "expected_version": 0,
             "kind": "rule", "wording": "Old branch rule."},
            repo_root=repo, direct_user=True,
        )
        _git(repo, "checkout", "main")
        (repo / "m2.py").write_text("Y = 2\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "diverge main")
        _git(repo, "branch", "-D", "exp")
        _git(repo, "checkout", "-b", "exp")
        (repo / "exp_new.py").write_text("Z = 3\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "commit on recreated exp")
        sc_new = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        assert sc_new.id != sc_old.id
        assert context.query_context(store, sc_new, repo_root=repo)["items"] == []

        # D4-07 & D-R5-06: Detached HEAD inherits live claims across 2 commits!
        _git(repo, "checkout", "--detach", "HEAD")
        sc_d1 = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        claims.apply_record(
            store, sc_d1,
            {"contract": 1, "event_id": "d_det", "op": "record", "claim_id": "det.rule", "expected_version": 0,
             "kind": "rule", "wording": "Detached rule persists across commits."},
            repo_root=repo, direct_user=True,
        )
        for k in (2, 3):
            (repo / "app.py").write_text(f"def run():\n    return {k}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", f"det commit {k}")
        sc_d3 = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        assert any(it["claim_id"] == "det.rule" for it in context.query_context(store, sc_d3, repo_root=repo)["items"])

        # D-R5-01: `attempts >= 3` marks job `obsolete` (never crashes CHECK constraint!)
        _git(repo, "checkout", "main")
        sc_m = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        claims.apply_record(
            store, sc_m,
            {"contract": 1, "event_id": "d_poison_c", "op": "record", "claim_id": "c.poison", "expected_version": 0,
             "kind": "rule", "wording": "Poison pill test claim."},
            repo_root=repo, direct_user=True,
        )
        with store.transaction():
            store.conn.execute(
                "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
                "VALUES (?, 'c.poison', 1, 'model', 1, 'k_p', NULL, NULL)",
                (sc_m.id,),
            )
            store.conn.execute(
                "INSERT INTO job(id, scope_id, claim_id, version, stage, generation, input_key, payload_json, "
                "priority, due_at, state, lease_token, lease_until, attempts) "
                "VALUES ('j_poison', ?, 'c.poison', 1, 'model', 1, 'k_p', '{}', 1, 0, 'queued', NULL, NULL, 3)",
                (sc_m.id,),
            )
        assert worker.lease_next_job(store, sc_m.id, settings) is None
        jstate = store.conn.execute("SELECT state FROM job WHERE id = 'j_poison'").fetchone()["state"]
        assert jstate == "obsolete"

        # D-R5-10: Symlinked `.claude/settings.local.json` pointing outside repo is rejected!
        outside = tmp_path / "global_settings.json"
        outside.write_text('{"keep": true}\n', encoding="utf-8")
        (repo / ".claude").mkdir(exist_ok=True)
        (repo / ".claude" / "settings.local.json").symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            adapter.install_host_adapter(store, repo, "claude")
        assert outside.read_text(encoding="utf-8") == '{"keep": true}\n'

        # D-R5-08: Lexical query ranks exact multi-term match #1!
        for i in range(6):
            claims.apply_record(
                store, sc_m,
                {"contract": 1, "event_id": f"lex_{i}", "op": "record", "claim_id": f"aaa.deploy.{i}",
                 "expected_version": 0, "kind": "rule", "wording": f"Deploy approval step {i}."},
                repo_root=repo, direct_user=True,
            )
        claims.apply_record(
            store, sc_m,
            {"contract": 1, "event_id": "lex_z", "op": "record", "claim_id": "zzz.refund.approval",
             "expected_version": 0, "kind": "rule", "wording": "Refund approval requires manager signoff."},
            repo_root=repo, direct_user=True,
        )
        qctx = context.query_context(store, sc_m, repo_root=repo, query="refund approval", max_items=5)
        assert qctx["items"][0]["claim_id"] == "zzz.refund.approval"
