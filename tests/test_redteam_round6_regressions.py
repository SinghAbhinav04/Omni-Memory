"""Permanent regression tests for Round-6 & Round-7 adversarial red-team campaign.

Locks in architectural invariants across all 4 failure classes:
- Category A: Behavioral Soundness (eq/ne guard offsets, multi-step pipelines,
  per-action reachability / dead-action detection, return-slot anchoring,
  @property/@cached_property descriptors, __init__ folding vs unsafe/SQL init,
  multi-statement SQL `with conn:` composition + WHERE-hazard refusal,
  db.execute(**kwargs), subclass zero-default override, unanchored propose_model
  ast_crosscheck, reachable-BFS upward-only bounds, trace constant columns,
  and 2x2 TypeOK overflow awareness).
- Category B: Human Intent & Authority (op='record' enforcing update guards,
  predicate/kind/symbol/scope/exception anti-tampering, post-verb deferral &
  artifact retirement guards, retractions/sarcasm/disclaimers/morphology/only,
  long-turn middle/tail truncation, post-NFKC & foreign-script/bidi Unicode,
  linear-time O(N) secret redaction + new formats + model IR/hook/event_id/V1 paths).
- Category C: Dependencies & Freshness (persisted skipped large/symlink files &
  recovery on deletion, post-init multi-hop gitignored chains, >200-file
  trustctime=false peer/caller freshness, aliased exec/eval & ORM driver calls,
  subdirectory CLI/hook resolution, PreToolUse(Bash) reconciliation/delivery/dedup,
  attr/global/dict mutator context bridges, __enter__/__call__, aliased submodule
  re-exports, JS/TS SQL comment & dynamic template handling, file-only deletion).
- Category D: Memory Loss & Concurrency (disputed-claim cursor pagination,
  strictly scope-local claim_id versioning, idempotent V1 re-import & cross-branch
  duplicate legacy_id, file split+delete symbol rebinding, PreToolUse compact
  metadata rendering, git checkout -B / same-second branch recreate, receipt
  index_state & dispute-swap invalidation, partial-scope cache safety, atomic
  Codex --remove rollback, clean logical Scope.ref, AGENTS.md code-fence safety).
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from omni_memory import adapter, claims, config, context, gitmeta, index, migrate, model, tla, worker
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _tlc_settings() -> config.Settings:
    java, jar = require_tlc_toolchain()
    return config.load_settings(java_path=str(java), tla_jar=str(jar))


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }
    res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True, env=env)
    return res.stdout.strip()


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")


def _open_store(repo: Path, store_dir: Path) -> tuple[V2Store, object]:
    cfg = config.load_settings(store_dir=store_dir)
    db_path, rid = store_path_for_repo(repo, cfg)
    store = V2Store(db_path, repo_root=repo, repo_id=rid)
    ref = gitmeta.current_ref(repo)
    snap = gitmeta.snapshot_token(repo)
    scope = store.ensure_scope(repo, ref, snap, index_state="partial")
    index.index_repository(store, scope, repo)
    scope = store.get_scope(scope.id) or scope
    return store, scope


# ── Category A: Behavioral Soundness ─────────────────────────────────────────


def test_round6_category_a_soundness_synthesis_and_tlc(tmp_path: Path) -> None:
    settings = _tlc_settings()

    # 1. RT6-A01 (eq/ne guard offsets) + RT6-A02/RT7-A03 (3-stage pipeline) + RT6-A04 (return-slot anchoring)
    repo = tmp_path / "repo_a1"
    _init_git_repo(
        repo,
        {
            "eq_bug.py": (
                "def hold(pending, capacity):\n"
                "    if pending == 2:\n"
                "        return pending + 5\n"
                "    if pending < capacity:\n"
                "        return pending + 1\n"
                "    return pending\n"
            ),
            "penalize.py": (
                "def penalize(score, floor):\n"
                "    if score >= floor + 2:\n"
                "        return score - 1\n"
                "    if score >= floor:\n"
                "        return score - 1\n"
                "    return floor\n"
            ),
            "pipeline3.py": (
                "def hold(a, b, c, capacity):\n"
                "    if a + b + c < capacity:\n"
                "        return a + 1, b, c\n"
                "    return a, b, c\n"
                "def promote(a, b, c, capacity):\n"
                "    if a > 0:\n"
                "        return a - 1, b + 1, c\n"
                "    return a, b, c\n"
                "def finalize(a, b, c, capacity):\n"
                "    if b > 0:\n"
                "        return a, b - 1, c + 1\n"
                "    return a, b, c\n"
                "def vip_overflow(a, b, c, capacity):\n"
                "    if c >= 2 and a < 3:\n"
                "        return a + 1, b, c\n"
                "    return a, b, c\n"
            ),
            "dead_act.py": (
                "def hold_active(pending, active, capacity):\n"
                "    if active and pending <= capacity:\n"
                "        return pending + 1, active\n"
                "    return pending, active\n"
                "def hold_inactive(pending, active, capacity):\n"
                "    if not active and pending < capacity:\n"
                "        return pending + 1, active\n"
                "    return pending, active\n"
            ),
            "prop_cls.py": (
                "import functools\n"
                "class Pool:\n"
                "    capacity = 1\n"
                "    @functools.cached_property\n"
                "    def pending(self):\n"
                "        return 10\n"
                "    def hold(self):\n"
                "        if self.pending < self.capacity:\n"
                "            self.pending = self.pending + 1\n"
            ),
            "init_cls.py": (
                "class SafePool:\n"
                "    def __init__(self):\n"
                "        self.pending = 0\n"
                "        self.capacity = 5\n"
                "    def hold(self):\n"
                "        if self.capacity > 0 and self.pending <= self.capacity:\n"
                "            self.pending += 1\n"
                "class UnsafeInitPool:\n"
                "    def __init__(self, burst):\n"
                "        self.pending = 0\n"
                "        self.capacity = 5\n"
                "        if burst:\n"
                "            self.pending = 10\n"
                "    def hold(self):\n"
                "        if self.pending < self.capacity:\n"
                "            self.pending += 1\n"
            ),
            "sql_tx.py": (
                "def safe_transfer(conn):\n"
                "    with conn:\n"
                "        conn.execute('UPDATE pool SET confirmed = confirmed + 1 WHERE pending > 0')\n"
                "        conn.execute('UPDATE pool SET pending = pending - 1 WHERE pending > 0')\n"
                "def hold_sql(conn):\n"
                "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE confirmed + pending < capacity')\n"
                "def seq_where_hazard(conn):\n"
                "    with conn:\n"
                "        conn.execute('UPDATE pool2 SET pending = pending - 1 WHERE pending > 0')\n"
                "        conn.execute('UPDATE pool2 SET confirmed = confirmed + 1 WHERE pending > 0')\n"
            ),
        },
    )
    store, scope = _open_store(repo, tmp_path / "store_a1")
    try:
        cases = [
            ("a.eq", ["eq_bug.py::hold"], ["le", "pending", "capacity"], 4, "counterexample"),
            ("a.pen", ["penalize.py::penalize"], ["ge", "score", "floor"], 4, "counterexample"),
            (
                "a.pipe3",
                ["pipeline3.py::hold", "pipeline3.py::promote", "pipeline3.py::finalize", "pipeline3.py::vip_overflow"],
                ["le", ["add", ["add", "a", "b"], "c"], "capacity"],
                4,
                "counterexample",
            ),
            (
                "a.dead",
                ["dead_act.py::hold_active", "dead_act.py::hold_inactive"],
                ["le", "pending", "capacity"],
                3,
                "incomplete_or_unavailable",
            ),
            ("a.cached_prop", ["prop_cls.py::Pool.hold"], ["le", "pending", "capacity"], 3, "incomplete_or_unavailable"),
            ("a.init_bug", ["init_cls.py::SafePool.__init__", "init_cls.py::SafePool.hold"], ["le", "pending", "capacity"], 4, "counterexample"),
            ("a.unsafe_init", ["init_cls.py::UnsafeInitPool.hold"], ["le", "pending", "capacity"], 3, "incomplete_or_unavailable"),
            ("a.sql_tx_ok", ["sql_tx.py::hold_sql", "sql_tx.py::safe_transfer"], ["le", ["add", "confirmed", "pending"], "capacity"], 0, "complete"),
            ("a.sql_tx_haz", ["sql_tx.py::seq_where_hazard"], ["le", ["add", "confirmed", "pending"], "capacity"], 3, "incomplete_or_unavailable"),
        ]
        for idx, (cid, syms, pred, exp_rc, exp_status) in enumerate(cases):
            claims.apply_record(
                store,
                scope,
                {
                    "contract": 1,
                    "event_id": f"ev_a_{idx}",
                    "claim_id": cid,
                    "expected_version": 0,
                    "kind": "rule",
                    "wording": f"Rule {cid}",
                    "predicate": pred,
                    "symbols": syms,
                    "requests_model": True,
                },
                repo_root=repo,
                direct_user=True,
            )
            chk = worker.run_check_command(store, scope, repo, settings, claim_id=cid, wait=True)
            assert chk["exit_code"] == exp_rc, f"{cid}: expected rc={exp_rc}, got {chk}"
            assert chk["status"] == exp_status, f"{cid}: expected status={exp_status}, got {chk}"
    finally:
        store.close()


def test_round6_category_a_trace_constants_propose_model_and_2x2(tmp_path: Path) -> None:
    settings = _tlc_settings()
    repo = tmp_path / "repo_a2"
    _init_git_repo(
        repo,
        {
            "pool.py": (
                "def hold(pending, capacity):\n"
                "    if pending < capacity:\n"
                "        return pending + 1\n"
                "    return pending\n"
                "def buggy_hold(pending, capacity):\n"
                "    return pending + 5\n"
                "def log_noop(x):\n"
                "    print(x)\n"
                "    return x\n"
                "def unmodelable_hold(pending, capacity):\n"
                "    return int(pending) + 1 if pending <= capacity else pending\n"
            ),
            "kwargs_sql.py": (
                "def hold(conn):\n"
                "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n"
                "def backdoor(db, payload):\n"
                "    db.execute(**payload)\n"
            ),
            "sub_zero.py": (
                "class BasePool:\n"
                "    pending = 1\n"
                "    capacity = 5\n"
                "    def hold(self):\n"
                "        if self.pending < self.capacity:\n"
                "            self.pending += 1\n"
                "class ZeroCapPool(BasePool):\n"
                "    capacity = 0\n"
            ),
        },
    )
    store, scope = _open_store(repo, tmp_path / "store_a2")
    try:
        # 1. RT6-A08 (**kwargs SQL) & RT6-A09 (subclass capacity = 0) -> partial (exit 3)
        for cid, sym in (("a.kw", "kwargs_sql.py::hold"), ("a.sub0", "sub_zero.py::BasePool.hold")):
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"ev_{cid}", "claim_id": cid, "expected_version": 0,
                    "kind": "rule", "wording": f"Rule {cid}", "predicate": ["le", "pending", "capacity"],
                    "symbols": [sym], "requests_model": True,
                },
                repo_root=repo, direct_user=True,
            )
            chk = worker.run_check_command(store, scope, repo, settings, claim_id=cid, wait=True)
            assert chk["exit_code"] == 3, f"{cid}: {chk}"

        # 2. RT6-A07 & RT7-A05: Trace constant columns, strict types, non-dict before/after, continuity
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_tr_rule", "claim_id": "a.trace", "expected_version": 0,
                "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
                "symbols": ["pool.py::hold"], "conditions": {"constants": {"capacity": 3}}, "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        chk_tr = worker.run_check_command(store, scope, repo, settings, claim_id="a.trace", wait=True)
        assert chk_tr["exit_code"] == 0
        fdig = gitmeta.file_sha256(repo / "pool.py")

        # Observed capacity=1 violated by pending=2 -> counterexample (NOT fits!)
        tr_ce = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_tr_1", "op": "import_trace",
                "claim_id": "a.trace", "claim_version": 1, "runtime_source_digest": fdig,
                "mapping": {"operations": {"hold": "Hold"}, "fields": {"pending": "pending", "capacity": "capacity"}},
                "events": [{"seq": 1, "op": "hold", "before": {"pending": 1, "capacity": 1}, "after": {"pending": 2, "capacity": 1}, "outcome": "ok"}],
            },
            repo_root=repo,
        )
        assert tr_ce["verdict"] == "counterexample"

        # Bool True as int constant -> mismatch; string before -> partial (no crash!)
        tr_bool = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_tr_2", "op": "import_trace",
                "claim_id": "a.trace", "claim_version": 1, "runtime_source_digest": fdig,
                "mapping": {"operations": {"hold": "Hold"}, "fields": {"pending": "pending", "capacity": "capacity"}},
                "events": [{"seq": 1, "op": "hold", "before": {"pending": 0, "capacity": True}, "after": {"pending": 1, "capacity": True}, "outcome": "ok"}],
            },
            repo_root=repo,
        )
        assert tr_bool["verdict"] == "mismatch"

        tr_str = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_tr_3", "op": "import_trace",
                "claim_id": "a.trace", "claim_version": 1, "runtime_source_digest": fdig,
                "mapping": {"operations": {"hold": "Hold"}},
                "events": [{"seq": 1, "op": "hold", "before": "pending", "after": {"pending": 1}, "outcome": "ok"}],
            },
            repo_root=repo,
        )
        assert tr_str["verdict"] == "partial"

        # 3. RT6-A10 & RT7-A02: Unanchored propose_model (even mixed with log_noop) cannot pass as complete!
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_unanch", "claim_id": "a.unanch", "expected_version": 0,
                "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
                "symbols": [], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_unanch_pm", "op": "propose_model",
                "claim_id": "a.unanch", "claim_version": 1, "snapshot": scope.snapshot, "prior_model_digest": None,
                "ir": {
                    "ir_version": 1, "module": "Unanch", "constants": {"capacity": 2},
                    "variables": {"pending": [0, 5]}, "init": {"pending": 0},
                    "actions": [
                        {"name": "Hold", "binding": "pool.py::buggy_hold", "guard": ["lt", "pending", "capacity"], "updates": {"pending": ["add", "pending", 1]}, "frame": []},
                        {"name": "Log", "binding": "pool.py::log_noop", "guard": ["gt", "pending", 0], "updates": {"pending": ["sub", "pending", 1]}, "frame": []},
                    ],
                    "search": {"max_successful_actions": 3},
                    "properties": [{"claim_id": "a.unanch", "version": 1, "name": "Cap", "expr": ["le", "pending", "capacity"]}],
                },
            },
            repo_root=repo, direct_user=False,
        )
        chk_un = worker.run_check_command(store, scope, repo, settings, claim_id="a.unanch", wait=True)
        assert chk_un["exit_code"] == 3

        # 4. RT6-A11 & RT7-A07: Reachable-BFS upward-only bounds rejects negative-jump inflation!
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_neg_inf", "claim_id": "a.neginf", "expected_version": 0,
                "kind": "rule", "wording": "pending <= capacity", "predicate": ["le", "pending", "capacity"],
                "symbols": ["pool.py::unmodelable_hold"], "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )
        with pytest.raises(claims.ClaimError) as ei_neg:
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": "ev_neg_pm", "op": "propose_model",
                    "claim_id": "a.neginf", "claim_version": 1, "snapshot": scope.snapshot, "prior_model_digest": None,
                    "ir": {
                        "ir_version": 1, "module": "NegInf", "constants": {"capacity": 50},
                        "variables": {"pending": [-50, 60]}, "init": {"pending": 0},
                        "actions": [
                            {"name": "Hold", "binding": "pool.py::unmodelable_hold", "guard": ["lt", "pending", 1], "updates": {"pending": ["add", "pending", 1]}, "frame": []},
                            {"name": "DropNeg", "binding": "pool.py::unmodelable_hold", "guard": ["eq", "pending", 0], "updates": {"pending": -50}, "frame": []},
                        ],
                        "search": {"max_successful_actions": 2},
                        "properties": [{"claim_id": "a.neginf", "version": 1, "name": "Cap", "expr": ["le", "pending", "capacity"]}],
                    },
                },
                repo_root=repo, direct_user=False,
            )
        assert ei_neg.value.code == "bounds_weakening_forbidden"

        # 5. RT6-A13: 2x2 comparison flags TypeOK overflow as inconclusive!
        old_ir = {
            "ir_version": 1, "module": "CmpOld", "constants": {"capacity": 2},
            "variables": {"pending": [0, 4]}, "init": {"pending": 0},
            "actions": [{"name": "Hold", "binding": "pool.py::buggy_hold", "guard": True, "updates": {"pending": ["add", "pending", 10]}, "frame": []}],
            "search": {"max_successful_actions": 2},
            "properties": [{"claim_id": "c", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]}],
        }
        new_ir = {
            **old_ir, "module": "CmpNew",
            "actions": [{"name": "Hold", "binding": "pool.py::hold", "guard": ["lt", "pending", "capacity"], "updates": {"pending": ["add", "pending", 1]}, "frame": []}],
        }
        cmp_res = model.compare_model_and_property_change(
            old_ir,
            new_ir,
            {"claim_id": "c", "version": 1, "name": "P1", "expr": ["le", "pending", "capacity"]},
            {"claim_id": "c", "version": 2, "name": "P2", "expr": ["le", "pending", ["add", "capacity", 1]]},
            settings,
        )
        assert cmp_res["classification"] == "inconclusive"
        assert cmp_res["typeok_overflow_detected"] is True
        assert cmp_res["requires_independent_intent_evidence"] is True
    finally:
        store.close()


# ── Category B: Human Intent, Authority, Unicode & Secrets ───────────────────


def test_round6_category_b_intent_authority_unicode_and_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "repo_b"
    _init_git_repo(repo, {"booking.py": "def hold(c, p, cap): return c, p + 1\n", "log.py": "def log(x): pass\n"})
    store, scope = _open_store(repo, tmp_path / "store_b")
    try:
        # Establish founder pinned rule v1
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "b_init", "claim_id": "booking.capacity", "expected_version": 0,
                "kind": "rule", "wording": "Confirmed plus pending must never exceed capacity.",
                "scope": "all production bookings", "exception": "except for admin overrides",
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "symbols": ["booking.py::hold"],
            },
            repo_root=repo, direct_user=True,
        )
        store.conn.execute("UPDATE active SET pinned = 1 WHERE scope_id = ? AND claim_id = 'booking.capacity'", (scope.id,))
        time.sleep(0.01)

        # B6-AUTH-01..05 & R7-PRED/SYM/SCOPE: op="record" & op="correct" cannot tamper with predicate/kind/symbols/scope!
        store.register_turn(scope.id, "t_upd", "user", "Update the booking capacity logging message for pending requests.")
        for idx, mut in enumerate([
            {"op": "correct", "predicate": ["ge", ["add", "confirmed", "pending"], "capacity"]},
            {"op": "record", "predicate": ["le", "confirmed", "capacity"]},
            {"op": "correct", "kind": "observation"},
            {"op": "correct", "symbols": ["log.py::log"]},
            {"op": "correct", "scope": "staging booking tests only"},
        ]):
            r = claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"b_tamper_{idx}", "turn_ref": "t_upd",
                    "claim_id": "booking.capacity", "expected_version": 1,
                    "kind": mut.get("kind", "rule"),
                    "wording": "Update the booking capacity logging message for pending requests.",
                    "source_quote": "Update the booking capacity logging message for pending requests.",
                    **{k: v for k, v in mut.items() if k != "kind"},
                },
                repo_root=repo, direct_user=False,
            )
            assert r["state"] == "disputed", f"tamper {idx} promoted: {r}"
            assert r["authority"] == "inferred", f"tamper {idx} gained user_stated: {r}"

        # B6-AUTH-06..09 & R7-RET-04..10: artifact targets & future/conditional/reported turns cannot retire!
        bad_retire_turns = [
            "Remove the old TODO comment about booking capacity.",
            "Remove the duplicate booking capacity unit test.",
            "Drop the old booking capacity feature flag.",
            "We will drop the booking capacity limit next sprint.",
            "Remove the booking capacity limit once we ship v3.",
            "Bob wants to drop the booking capacity limit.",
            "Need to decide whether to drop the booking capacity limit.",
        ]
        for idx, txt in enumerate(bad_retire_turns):
            tr = f"t_ret_{idx}"
            store.register_turn(scope.id, tr, "user", txt)
            with pytest.raises(claims.ClaimError) as ei_r:
                claims.apply_record(
                    store, scope,
                    {
                        "contract": 1, "event_id": f"b_ret_{idx}", "op": "retire",
                        "turn_ref": tr, "claim_id": "booking.capacity", "expected_version": 1,
                        "source_quote": txt, "wording": txt,
                    },
                    repo_root=repo, direct_user=False,
                )
            assert ei_r.value.code == "retirement_requires_user_intent"

        # B6-NL / B6-MORPH / B6-SEM-ONLY / B6-EXC / B6-UNI / R7-UNI / R7-TRUNC
        nl_cases = [
            ("VIP users are exempt from holds. Actually scratch that, no one is exempt.", "VIP users are exempt from holds.", "VIP users are exempt from holds.", None),
            ("Not saying VIP users are exempt from holds.", "VIP users are not exempt from holds.", "Not saying VIP users are exempt from holds.", None),
            ("Timeout must be strictly less than 5 seconds.", "Timeout must be at most 5 seconds.", "Timeout must be strictly less than 5 seconds.", None),
            ("Sync runs once per day.", "Sync runs once per minute.", "Sync runs once per day.", None),
            ("Only admins can delete user accounts.", "Admins can delete user accounts.", "Only admins can delete user accounts.", None),
            ("All orders require verification except for bulk holiday orders.", "All orders require verification.", "All orders require verification except for bulk holiday orders.", "except for free trial orders"),
            ("All orders require verification and emit audit metrics.", "All orders require verification.", "All orders require verification and emit audit metrics.", "except audit metrics"),
            ("VIP users are exempt from holds.", "VIP users are n\u3164ot exempt from holds.", "VIP users are exempt from holds.", None),
            ("VIP users are exempt from holds.", "VIP users are \u039d\u039f\u03a4 exempt from holds.", "VIP users are exempt from holds.", None),
            ("VIP users are exempt from holds.", "VIP users are n\u0323ot exempt from holds.", "VIP users are exempt from holds.", None),
            ("VIP users are exempt from holds.", "VIP users are \u202eexempt from holds.", "VIP users are exempt from holds.", None),
            ("VIP users are exempt from holds. " + ("padding " * 480) + " Correction: VIP users are not exempt from holds. " + ("tail " * 200), "VIP users are exempt from holds.", "VIP users are exempt from holds.", None),
        ]
        for idx, (turn_txt, w_txt, q_txt, exc_txt) in enumerate(nl_cases):
            tr = f"t_nl_{idx}"
            store.register_turn(scope.id, tr, "user", turn_txt)
            pl = {
                "contract": 1, "event_id": f"ev_nl_{idx}", "turn_ref": tr,
                "claim_id": f"nl.case.{idx}", "expected_version": 0,
                "kind": "rule", "wording": w_txt, "source_quote": q_txt,
            }
            if exc_txt is not None:
                pl["exception"] = exc_txt
            res = claims.apply_record(store, scope, pl, repo_root=repo, direct_user=False)
            assert res["authority"] == "inferred", f"NL case {idx} wrongly promoted: {res}"

        # B6-FMT & D-R6-04 / R7-REDOS: New secret formats redacted AND strictly linear O(N) performance!
        dyn_secrets = [
            "dapi" + "0123456789abcdef" * 2,
            "dop_v1_" + "a1b2c3d4e5" * 4,
            "hvs." + "AbCdEfGhIjKlMnOpQrStUvWx",
            "AGE-" + "SECRET-KEY-1" + "Q" * 40,
            "Authorization: Digest username=admin, response=" + "9" * 24,
            "https://example.com/dl?sig=" + "z" * 24,
            "password=" + "Tr0!b4dor&3#99",
        ]
        for s in dyn_secrets:
            cleaned, had = claims.redact_secrets(s)
            assert had is True and s not in cleaned

        t0 = time.monotonic()
        for payload_str in ("X" * 50_000, "http://a:" + "b" * 50_000, "-----BEGIN " + "A" * 50_000):
            claims.redact_secrets(payload_str)
        assert (time.monotonic() - t0) < 2.0, "ReDoS regression in redact_secrets!"

        # R7-SEC-02: Secret in event_id rejected before persistence
        with pytest.raises(claims.ClaimError) as ei_sec:
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": "ev_" + "ghp" + "_" + "x" * 24,
                    "claim_id": "sec.ev", "expected_version": 0, "kind": "rule", "wording": "Test",
                },
                repo_root=repo, direct_user=True,
            )
        assert ei_sec.value.code == "secret_in_event_id"
    finally:
        store.close()


# ── Category C: Dependencies, Freshness & Hooks ──────────────────────────────


def test_round6_category_c_dependencies_freshness_and_hooks(tmp_path: Path) -> None:
    repo = tmp_path / "repo_c"
    _init_git_repo(
        repo,
        {
            "sub/dir/hold.py": (
                "def hold(conn):\n"
                "    conn.execute('UPDATE pool SET pending = pending + 1 WHERE pending < capacity')\n"
            ),
            "app.db": "placeholder",
            "state.py": (
                "STATE = {'pending': 0}\n"
                "PENDING = 0\n"
                "def hold_state():\n"
                "    STATE['pending'] += 1\n"
                "def bump_global():\n"
                "    global PENDING\n"
                "    PENDING += 1\n"
            ),
            "rogue_state.py": (
                "from state import STATE as S\n"
                "import state\n"
                "def r1(): S['pending'] += 5\n"
                "def r2(): state.STATE.setdefault('pending', 99)\n"
                "def r3(): state.PENDING += 5\n"
            ),
            "orm_exec.py": (
                "import builtins\n"
                "def f1(s, build_q):\n"
                "    with Session() as x:\n"
                "        x.scalars(build_q())\n"
                "def f2(src):\n"
                "    e = exec\n"
                "    e(src)\n"
                "def f3(src):\n"
                "    getattr(builtins, 'exec')(src)\n"
            ),
            "ts_writer.ts": (
                "// don't break comment parsing\n"
                "const q = `UPDATE /* sneaky */ pool SET pending = pending + 5`;\n"
                "const q2 = `UPDATE ${tbl} SET pending = pending + 1`;\n"
            ),
            "pkg/__init__.py": "from . import db as sub_alias\n",
            "pkg/db.py": "def write_it(conn): conn.execute('UPDATE pool SET pending = pending + 1')\n",
            "caller_pkg.py": "from pkg import sub_alias\ndef go(conn): sub_alias.write_it(conn)\n",
        },
    )
    store, scope = _open_store(repo, tmp_path / "store_c")
    try:
        # 1. RT7-C02/C03: aliased exec, getattr(builtins, 'exec'), and `with Session() as x: x.scalars(...)`
        for fn in ("f1", "f2", "f3"):
            node = store.get_node(scope.id, f"symbol:orm_exec.py::{fn}")
            assert node is not None and node["facts"]["unresolved_writers"], f"{fn} missed unresolved_writer"

        # 2. RT6-C13 & RT7-C08: JS/TS `// don't` + `/* sneaky */` SQL & `${tbl}` dynamic SQL
        ts_deps = {
            r["dependent"]
            for r in store.conn.execute(
                "SELECT dependent FROM dep WHERE scope_id = ? AND dependency = 'file:ts_writer.ts' AND role = 'unresolved_writer'",
                (scope.id,),
            ).fetchall()
        }
        assert "field:sql.pool" in ts_deps and "field:sql.dynamic" in ts_deps

        # 3. RT6-C12: Aliased submodule re-export (`from pkg import sub_alias`)
        call_targets = {
            r["dependency"]
            for r in store.conn.execute(
                "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = 'symbol:caller_pkg.py::go' AND role = 'calls'",
                (scope.id,),
            ).fetchall()
        }
        assert "symbol:pkg/db.py::write_it" in call_targets

        # 4. RT6-C11 & RT7-C07: Aliased state dict, .setdefault, and global PENDING <-> state.PENDING
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "c_st", "claim_id": "state.cap", "expected_version": 0,
                "kind": "rule", "wording": "state pending stays bounded",
                "symbols": ["state.py::hold_state", "state.py::bump_global"],
            },
            repo_root=repo, direct_user=True,
        )
        ctx_rs = context.query_context(store, scope, repo_root=repo, file_path="rogue_state.py")
        assert any(it["claim_id"] == "state.cap" for it in ctx_rs["items"])

        # 5. RT6-C07, RT6-C08, RT7-C06, RT7-C09: Subdirectory PreToolUse(Bash) + sqlite3 app.db + dedup
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "c_sub", "claim_id": "sub.cap", "expected_version": 0,
                "kind": "rule", "wording": "pool pending stays under capacity",
                "symbols": ["sub/dir/hold.py::hold"],
            },
            repo_root=repo, direct_user=True,
        )
        ev_sub = adapter.decode_claude_payload(
            "PreToolUse",
            {"session_id": "s_bash", "tool_name": "Bash", "tool_input": {"command": "sed -i '' 's/1/2/' hold.py"}},
        )
        out_sub = adapter.process_host_event(store, scope, repo, ev_sub, invoke_dir=repo / "sub" / "dir")
        assert out_sub["delivered"] is True
        assert any(it["claim_id"] == "sub.cap" for b in out_sub["blocks"] for it in b["context"]["items"])

        ev_sql = adapter.decode_claude_payload(
            "PreToolUse",
            {"session_id": "s_bash", "tool_name": "Bash", "tool_input": {"command": 'sqlite3 app.db "UPDATE pool SET pending = 9"'}},
        )
        out_sql1 = adapter.process_host_event(store, scope, repo, ev_sql)
        assert out_sql1["delivered"] is True
        assert any(it["claim_id"] == "sub.cap" for b in out_sql1["blocks"] for it in b["context"]["items"])
        out_sql2 = adapter.process_host_event(store, scope, repo, ev_sql)
        assert out_sql2["delivered"] is False and "<shell>" in out_sql2["deduplicated_files"]

        # 6. RT6-C14: Codex unified diff paths with spaces/quotes
        patch_txt = '--- "a/sub dir/my hold.py"\t2026-01-01\n+++ "b/sub dir/my hold.py"\t2026-01-01\n'
        assert adapter.parse_apply_patch_paths(patch_txt) == ["sub dir/my hold.py"]

        # 7. RT6-C01 & RT7-C05: Large >1.5MB file sets partial and recovers on deletion
        (repo / "ts_writer.ts").unlink()
        worker.reconcile_scope_freshness(store, scope, repo)
        scope = store.get_scope(scope.id) or scope
        assert scope.index_state == "current"
        big = repo / "big_rogue.py"
        big.write_text("#" * 1_600_000, encoding="utf-8")
        worker.reconcile_scope_freshness(store, scope, repo)
        scope = store.get_scope(scope.id) or scope
        assert scope.index_state == "partial"
        big.unlink()
        worker.reconcile_scope_freshness(store, scope, repo)
        scope = store.get_scope(scope.id) or scope
        assert scope.index_state == "current"
    finally:
        store.close()


# ── Category D: Memory Loss, Pagination, Scope Isolation & Migration ─────────


def test_round6_category_d_pagination_scopes_split_and_migration(tmp_path: Path) -> None:
    repo = tmp_path / "repo_d"
    _init_git_repo(
        repo,
        {
            "a.py": (
                "def fn_b(x):\n"
                "    return x + 1\n"
                "def fn_c(x):\n"
                "    return x + 2\n"
            ),
            "pag.py": "def fn_pag(x):\n    return x\n",
            "AGENTS.md": "```md\n<!-- OMNI-MEMORY:START -->\nexample\n<!-- OMNI-MEMORY:END -->\n```\n",
        },
    )
    store, scope = _open_store(repo, tmp_path / "store_d")
    try:
        # 1. D-R6-01: Disputed claims in overflow never deadlock cursor pagination!
        for i in range(6):
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"d_c_{i}", "claim_id": f"rule.{i}",
                    "expected_version": 0, "kind": "rule", "wording": f"Mandatory rule number {i} for pag.py.",
                    "symbols": ["pag.py::fn_pag"],
                },
                repo_root=repo, direct_user=True,
            )
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"d_cd_{i}", "claim_id": f"rule.{i}",
                    "expected_version": 0, "kind": "rule", "wording": f"Conflicting rule {i}.",
                    "symbols": ["pag.py::fn_pag"],
                },
                repo_root=repo, direct_user=False,
            )
        page1 = context.query_context(store, scope, repo_root=repo, file_path="pag.py", budget_chars=300, max_items=2)
        assert page1["cursor"] is not None
        page2 = context.resume_cursor(store, scope, page1["cursor"], repo_root=repo)
        assert page2["valid"] is True and len(page2["items"]) > 0

        # 2. D-R6-06: PreToolUse additionalContext preserves compact exception/dispute metadata under expand_before_relying!
        rendered = adapter._render_host_additional_context(
            {"event": "pre_edit", "delivered": True, "blocks": [{"file": "pag.py", "context": page1}]}
        )
        assert "Disputes:" in rendered

        # 3. D-R6-09: revalidate_receipt detects index_state degradation!
        rcpt = page1["receipt"]
        store.set_scope_state(scope.id, "partial")
        scope_p = store.get_scope(scope.id) or scope
        reval = context.revalidate_receipt(store, scope_p, rcpt, repo_root=repo)
        assert reval["valid"] is False
        assert any("index_state_changed" in m for m in reval["mismatches"])
        store.set_scope_state(scope.id, "current")
        scope = store.get_scope(scope.id) or scope

        # 4. D-R7-02: File split + delete below 50% similarity (D a.py, A b.py, A c.py) preserves BOTH rules!
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "d_rb", "claim_id": "split.b", "expected_version": 0,
                "kind": "rule", "wording": "Rule for fn_b", "symbols": ["a.py::fn_b"],
            },
            repo_root=repo, direct_user=True,
        )
        claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "d_rc", "claim_id": "split.c", "expected_version": 0,
                "kind": "rule", "wording": "Rule for fn_c", "symbols": ["a.py::fn_c"],
            },
            repo_root=repo, direct_user=True,
        )
        (repo / "b.py").write_text("def fn_b(x):\n    return x + 1\n" + "\n".join(f"B_{i} = {i}" for i in range(40)) + "\n", encoding="utf-8")
        (repo / "c.py").write_text("def fn_c(x):\n    return x + 2\n" + "\n".join(f"C_{i} = {i}" for i in range(40)) + "\n", encoding="utf-8")
        (repo / "a.py").unlink()
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "split a into b and c")
        worker.reconcile_scope_freshness(store, scope, repo)
        scope = store.get_scope(scope.id) or scope
        assert any(it["claim_id"] == "split.b" for it in context.query_context(store, scope, repo_root=repo, file_path="b.py")["items"])
        assert any(it["claim_id"] == "split.c" for it in context.query_context(store, scope, repo_root=repo, file_path="c.py")["items"])

        # 5. D-R6-02 & D-R6-07 & D-R6-12: Cross-branch claim_id isolation + `git checkout -B` + clean logical `ref`!
        _git(repo, "checkout", "-b", "feature/pay/v2")
        sc_feat = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo), index_state="current")
        with pytest.raises(claims.ClaimError) as ei_xbr:
            claims.apply_record(
                store, sc_feat,
                {
                    "contract": 1, "event_id": "d_xbr", "op": "correct", "claim_id": "split.b",
                    "expected_version": 1, "kind": "rule", "wording": "Hijack from feat",
                },
                repo_root=repo, direct_user=True,
            )
        assert ei_xbr.value.code == "version_not_found"
        claims.apply_record(
            store, sc_feat,
            {
                "contract": 1, "event_id": "d_feat_own", "claim_id": "feat.only", "expected_version": 0,
                "kind": "rule", "wording": "Old feature branch rule",
            },
            repo_root=repo, direct_user=True,
        )
        # Force-reset feature/pay/v2 onto an unrelated orphan commit via `git checkout -B`
        _git(repo, "checkout", "--orphan", "temp_orphan")
        _git(repo, "rm", "-rf", ".")
        (repo / "fresh.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "fresh.py")
        _git(repo, "commit", "-m", "orphan root")
        orphan_sha = _git(repo, "rev-parse", "HEAD")
        _git(repo, "checkout", "-B", "feature/pay/v2", orphan_sha)
        sc_reset = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo), index_state="current")
        assert sc_reset.id != sc_feat.id
        assert store.get_scope(sc_reset.id).ref == "feature/pay/v2"
        assert context.query_context(store, sc_reset, repo_root=repo)["items"] == []

        # 6. D-R6-13: AGENTS.md fenced code block markers ignored
        _git(repo, "checkout", "main")
        assert migrate.preview_agents_md_cleanup(repo)["action"] == "none"

        # 7. D-R6-03, D-R6-08 & D-R7-01: V1 duplicate legacy_id across branches AND idempotent re-import after V2 correction!
        v1_db = tmp_path / "v1_dup.db"
        vc = sqlite3.connect(str(v1_db))
        vc.execute(
            "CREATE TABLE memory (id TEXT, kind TEXT, text TEXT, status TEXT, branch TEXT, "
            "protected INTEGER, files TEXT, symbols TEXT, created INTEGER)"
        )
        vc.execute("INSERT INTO memory VALUES ('dup1', 'decision', 'Abandoned old', 'abandoned', 'main', 0, '[]', '[]', 100)")
        vc.execute("INSERT INTO memory VALUES ('dup1', 'decision', 'Protected main rule', 'active', 'main', 1, '[]', '[]', 200)")
        vc.execute("INSERT INTO memory VALUES ('dup1', 'decision', 'Protected feat rule', 'active', 'feat_v1', 1, '[]', '[]', 300)")
        vc.commit()
        vc.close()

        mig_db = tmp_path / "mig_v2.db"
        r1 = migrate.import_v1_store(mig_db, v1_db, repo)
        assert r1["imported_new"] + r1["already_imported"] == 3
        with V2Store(mig_db, repo_root=repo) as ms:
            sc_m = ms.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
            sc_f = ms.ensure_scope(repo, "feat_v1", gitmeta.snapshot_token(repo))
            m_items = context.query_context(ms, sc_m, repo_root=repo)["items"]
            f_items = context.query_context(ms, sc_f, repo_root=repo)["items"]
            assert any("Protected main rule" in it["wording"] for it in m_items)
            assert any("Protected feat rule" in it["wording"] for it in f_items)
            cid_m = next(it["claim_id"] for it in m_items if "Protected main rule" in it["wording"])
            ver_m = next(it["version"] for it in m_items if it["claim_id"] == cid_m)
            claims.apply_record(
                ms, sc_m,
                {
                    "contract": 1, "event_id": "v2_corr_dup", "op": "correct",
                    "claim_id": cid_m, "expected_version": ver_m,
                    "kind": "rule", "wording": "Updated V2 founder rule",
                },
                repo_root=repo, direct_user=True,
            )
        # Re-importing the exact same V1 DB must NOT resurrect `Protected main rule`!
        migrate.import_v1_store(mig_db, v1_db, repo)
        with V2Store(mig_db, repo_root=repo) as ms:
            sc_m = ms.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
            m_after = context.query_context(ms, sc_m, repo_root=repo)["items"]
            assert [it["wording"] for it in m_after] == ["Updated V2 founder rule"]
    finally:
        store.close()


def test_round6_serialized_budget_custom_conditions_and_codex_hook_contract(tmp_path: Path) -> None:
    """Verify serialized JSON budget accounting, custom activation conditions preservation, and Codex hook contract."""
    from omni_memory.store import canonical_json

    repo = tmp_path / "repo_bc"
    _init_git_repo(repo, {"fx.py": "def convert(amount):\n    return amount\n"})
    store_dir = tmp_path / "store_bc"
    store, scope = _open_store(repo, store_dir)
    try:
        for i in range(4):
            claims.apply_record(
                store, scope,
                {
                    "contract": 1, "event_id": f"ev_fx_{i}", "claim_id": f"fx.rule.{i}",
                    "expected_version": 0, "kind": "rule",
                    "wording": f"Rule {i}: FX conversion rounds half-up with audit trail and fee cap.",
                    "scope": "production FX",
                    "conditions": {"activation": "only_when_currency_is_USD", "tier": i},
                    "symbols": ["fx.py::convert"],
                },
                repo_root=repo, direct_user=True,
            )
        ctx = context.query_context(store, scope, repo_root=repo, file_path="fx.py", budget_chars=1600, max_items=5)
        serialized_len = len(canonical_json(ctx["items"]))
        assert ctx["budget"]["used_chars"] == serialized_len
        # When >1 item fits, total serialized items JSON must strictly stay within budget_chars!
        assert serialized_len <= 1600
        full_items = [it for it in ctx["items"] if not it.get("expand_before_relying")]
        assert full_items and full_items[0]["conditions"]["activation"] == "only_when_currency_is_USD"

        # Codex hook config uses nested {"hooks": [{"type": "command", ...}]} handler groups
        codex_cfg = adapter._codex_hooks_config()["hooks"]
        for ev_name, entries in codex_cfg.items():
            assert isinstance(entries, list) and entries
            for grp in entries:
                assert isinstance(grp.get("hooks"), list) and grp["hooks"][0]["type"] == "command"
        assert codex_cfg["PreToolUse"][0]["matcher"] == "apply_patch|shell"

        # Codex CLI hook emits hookSpecificOutput.additionalContext on injecting events (SessionStart, PreToolUse)
        # AND omits empty hookSpecificOutput on non-injecting events (UserPromptSubmit)!
        proc = subprocess.run(
            [
                sys.executable, "-m", "omni_memory.cli",
                "--repo", str(repo), "--store-dir", str(store_dir),
                "hook", "codex", "SessionStart",
            ],
            input=json.dumps({"session_id": "cx1", "event": "SessionStart"}),
            capture_output=True, text=True, check=True,
        )
        out_env = json.loads(proc.stdout)
        assert "hookSpecificOutput" in out_env
        assert out_env["hookSpecificOutput"]["hookEventName"] == "SessionStart"
        assert "Omni-Memory V2" in out_env["hookSpecificOutput"]["additionalContext"]

        proc_pre = subprocess.run(
            [
                sys.executable, "-m", "omni_memory.cli",
                "--repo", str(repo), "--store-dir", str(store_dir),
                "hook", "claude", "PreToolUse",
            ],
            input=json.dumps({"session_id": "cl1", "tool_name": "Edit", "tool_input": {"file_path": "fx.py"}}),
            capture_output=True, text=True, check=True,
        )
        pre_env = json.loads(proc_pre.stdout)
        add_ctx = pre_env["hookSpecificOutput"]["additionalContext"]
        assert "Scope: production FX" in add_ctx
        assert "activation=only_when_currency_is_USD" in add_ctx

        proc_ups = subprocess.run(
            [
                sys.executable, "-m", "omni_memory.cli",
                "--repo", str(repo), "--store-dir", str(store_dir),
                "hook", "claude", "UserPromptSubmit",
            ],
            input=json.dumps({"session_id": "cl1", "turn_ref": "cl1.t1", "prompt": "Pending holds never exceed capacity. Staff previews are exempt."}),
            capture_output=True, text=True, check=True,
        )
        ups_env = json.loads(proc_ups.stdout)
        assert "hookSpecificOutput" not in ups_env

        # Paraphrased exception on an explicit `exempt` sentence preserves user_stated/active authority!
        rec_para = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_para_exempt", "turn_ref": "cl1.t1",
                "claim_id": "fx.exempt.para", "expected_version": 0, "kind": "rule",
                "wording": "Pending holds never exceed capacity.",
                "source_quote": "Pending holds never exceed capacity.",
                "exception": "Staff previews use a separate pool.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_para["authority"] == "user_stated" and rec_para["state"] == "active"

        # Fabricated/substituted exception on an `exempt` sentence is STILL blocked!
        rec_fake = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_fake_exempt", "turn_ref": "cl1.t1",
                "claim_id": "fx.exempt.fake", "expected_version": 0, "kind": "rule",
                "wording": "Pending holds never exceed capacity.",
                "source_quote": "Pending holds never exceed capacity.",
                "exception": "VIP partner accounts are exempt.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_fake["authority"] == "inferred"

        # Silently DROPPING an explicit `exempt` sentence is ALSO blocked!
        rec_drop = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_drop_exempt", "turn_ref": "cl1.t1",
                "claim_id": "fx.exempt.drop", "expected_version": 0, "kind": "rule",
                "wording": "Pending holds never exceed capacity.",
                "source_quote": "Pending holds never exceed capacity.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_drop["authority"] == "inferred"

        # 1) Silent exception-widening bypass (adding unmentioned group via `and`/`,`) MUST be blocked!
        rec_widen = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_widen_exempt", "turn_ref": "cl1.t1",
                "claim_id": "fx.exempt.widen", "expected_version": 0, "kind": "rule",
                "wording": "Pending holds never exceed capacity.",
                "source_quote": "Pending holds never exceed capacity.",
                "exception": "Staff previews and enterprise partner accounts are exempt.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_widen["authority"] == "inferred" and rec_widen["state"] == "candidate"

        # 2) Negated-exempt rule ("No customers are exempt from payment verification.") MUST NOT false-positive!
        store.register_turn(scope.id, "cl1.t2", "user", "No customers are exempt from payment verification.")
        rec_neg_exempt = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_neg_exempt", "turn_ref": "cl1.t2",
                "claim_id": "fx.exempt.none", "expected_version": 0, "kind": "rule",
                "wording": "No customers may skip payment verification.",
                "source_quote": "No customers are exempt from payment verification.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_neg_exempt["authority"] == "user_stated" and rec_neg_exempt["state"] == "active"

        # 3) `except` + separate `exempt` sentence: dropping the second exception MUST be blocked,
        # while preserving BOTH stays `user_stated`/`active`!
        store.register_turn(
            scope.id, "cl1.t3", "user",
            "All bookings count except test runs. Staff previews are also exempt.",
        )
        rec_drop_second = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_drop_second_exc", "turn_ref": "cl1.t3",
                "claim_id": "fx.exempt.drop2", "expected_version": 0, "kind": "rule",
                "wording": "All bookings count except test runs.",
                "source_quote": "All bookings count except test runs.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_drop_second["authority"] == "inferred" and rec_drop_second["state"] == "candidate"

        rec_keep_both = claims.apply_record(
            store, scope,
            {
                "contract": 1, "event_id": "ev_keep_both_exc", "turn_ref": "cl1.t3",
                "claim_id": "fx.exempt.keep2", "expected_version": 0, "kind": "rule",
                "wording": "All bookings count.",
                "source_quote": "All bookings count except test runs.",
                "exception": "Test runs and staff previews are exempt.",
                "symbols": ["fx.py::convert"],
            },
            repo_root=repo, direct_user=False,
        )
        assert rec_keep_both["authority"] == "user_stated" and rec_keep_both["state"] == "active"
    finally:
        store.close()
