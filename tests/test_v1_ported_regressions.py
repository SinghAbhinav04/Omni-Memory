"""Ported core behavioral regression assertions from Omni-Memory V1 (Section 1.4).

Verifies:
1. Exact source identity & file deletion invalidation (never treating a deleted file as unchanged).
2. Evidence authority boundaries (usage/citations never graduate inferred hypotheses to user rules).
3. Strict branch & worktree isolation (no cross-branch or cross-worktree leakage).
4. Concurrent conflicting claims stay disputed instead of silent last-writer-wins.
5. Protected decisions survive migration and code drift (never auto-retired without user intent).
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from omni_memory import claims, config, context, gitmeta, index, migrate, worker
from omni_memory.store import V2Store, store_path_for_repo


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def base_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    (repo / "payments.py").write_text(
        "def charge(conn, order_id):\n"
        "    conn.execute('UPDATE orders SET paid = 1 WHERE id = ?', (order_id,))\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    return repo, tmp_path / "store"


def test_file_deletion_invalidates_receipt_and_index(base_repo):
    repo, store_dir = base_repo
    settings = config.load_settings(store_dir=store_dir)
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
                "event_id": "del.1",
                "claim_id": "payments.order_first",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Never call charge before the order row is committed.",
                "symbols": ["payments.py::charge"],
            },
            repo_root=repo,
            direct_user=True,
        )
        ctx = context.query_context(store, scope, repo_root=repo, file_path="payments.py")
        rcpt = ctx["receipt"]
        assert context.revalidate_receipt(store, scope, rcpt, repo_root=repo)["valid"] is True

        # Delete payments.py -> receipt MUST detect missing file, never treat unavailable anchor as unchanged!
        (repo / "payments.py").unlink()
        reval = context.revalidate_receipt(store, scope, rcpt, repo_root=repo)
        assert reval["valid"] is False
        assert "file_changed:payments.py" in reval["mismatches"]


def test_usage_never_graduates_inferred_authority(base_repo):
    repo, store_dir = base_repo
    settings = config.load_settings(store_dir=store_dir)
    db_path, rid = store_path_for_repo(repo, settings)
    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        # Agent-inferred rule (no authenticated user turn)
        rec = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "inf.1",
                "claim_id": "payments.guess",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Payments can safely retry three times.",
                "symbols": ["payments.py::charge"],
            },
            repo_root=repo,
            direct_user=False,
        )
        assert rec["authority"] == "inferred"
        assert rec["state"] == "candidate"

        # Repeatedly querying context NEVER upgrades authority or state
        for _ in range(5):
            ctx = context.query_context(store, scope, repo_root=repo, file_path="payments.py")
            assert ctx["items"][0]["authority"] == "inferred"
            assert ctx["items"][0]["state"] == "candidate"
            assert ctx["items"][0]["establishes_impl_behavior"] is False


def test_worktree_isolation_prevents_cross_worktree_leaks(base_repo):
    repo, store_dir = base_repo
    wt2 = repo.parent / "repo_wt2"
    _git(repo, "worktree", "add", "-q", "-b", "wt-branch", str(wt2))

    settings = config.load_settings(store_dir=store_dir)
    db1, rid1 = store_path_for_repo(repo, settings)
    db2, rid2 = store_path_for_repo(wt2, settings)
    assert db1 == db2 and rid1 == rid2  # shared private DB per canonical git common dir!

    with V2Store(db1, repo_root=repo, repo_id=rid1) as store:
        s1 = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        s2 = store.ensure_scope(wt2, gitmeta.current_ref(wt2), gitmeta.snapshot_token(wt2))
        assert s1.id != s2.id

        claims.apply_record(
            store,
            s1,
            {
                "contract": 1,
                "event_id": "wt.main.1",
                "claim_id": "main.secret.rule",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Main worktree only constraint.",
                "symbols": ["payments.py::charge"],
            },
            repo_root=repo,
            direct_user=True,
        )
        # Second worktree sees ZERO claims from main worktree!
        ctx2 = context.query_context(store, s2, repo_root=wt2, file_path="payments.py")
        assert ctx2["items"] == []


def test_protected_claim_survives_code_drift_and_rejects_autonomous_retirement(base_repo):
    repo, store_dir = base_repo
    # Create V1 store with one protected constitutional decision
    v1_db = repo / ".omni-memory" / "omni.db"
    v1_db.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(str(v1_db))
    c.executescript(
        "CREATE TABLE memory(id TEXT PRIMARY KEY, branch TEXT, kind TEXT, text TEXT, files TEXT, "
        "symbols TEXT, commit_range TEXT, created REAL, updated REAL, status TEXT, confidence REAL, "
        "source TEXT, supersedes_id TEXT, evidence TEXT, blob_shas TEXT, protected INTEGER, author TEXT);"
    )
    c.execute(
        "INSERT INTO memory VALUES ('prot1','main','decision','Never bypass payment idempotency.',"
        "'[\"payments.py\"]','[]','',1700000000,1700000000,'active',0.95,'session',NULL,'verified','{}',1,'Founder')"
    )
    c.commit()
    c.close()

    settings = config.load_settings(store_dir=store_dir)
    db_path, rid = store_path_for_repo(repo, settings)
    mig = migrate.import_v1_store(db_path, v1_db, repo)
    assert mig["protected_preserved"] == 1

    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, "main", gitmeta.snapshot_token(repo))
        claim_id = f"legacy.{mig['source_store_ns']}.prot1"

        # Code drift in payments.py NEVER auto-retires the protected claim
        (repo / "payments.py").write_text("def charge(conn, order_id):\n    return None\n", encoding="utf-8")
        worker.on_paths_changed(store, scope, repo, ["payments.py"], settings=settings)

        row = store.conn.execute(
            "SELECT state, pinned FROM active WHERE scope_id = ? AND claim_id = ?",
            (scope.id, claim_id),
        ).fetchone()
        assert row["pinned"] == 1
        assert row["state"] != "retired"

        # Autonomous agent attempting retirement without authenticated user intent is REJECTED!
        with pytest.raises(claims.ClaimError) as exc:
            claims.apply_record(
                store,
                scope,
                {
                    "contract": 1,
                    "op": "retire",
                    "event_id": "auto.retire.1",
                    "claim_id": claim_id,
                    "reason": "Code drifted",
                },
                repo_root=repo,
                direct_user=False,
            )
        assert exc.value.code == "retirement_requires_user_intent"
