"""M2 exit tests: incremental indexing, SQLite shared-resource discovery, roles, scope isolation."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _run_v2(repo: Path, store_dir: Path, *cli_args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    env["OMNI_MEMORY_HOME"] = str(store_dir)
    cmd = [sys.executable, "-m", "omni_memory.cli", "--repo", str(repo), *cli_args]
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=20,
    )


@pytest.fixture
def multi_writer_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")

    # Module A: booking service writing SQLite `bookings` table
    (repo / "booking_service.py").write_text(
        "def hold(conn, event_id):\n"
        "    cur = conn.execute('SELECT COUNT(*) FROM bookings WHERE event_id = ?', (event_id,))\n"
        "    conn.execute('INSERT INTO bookings(event_id, status) VALUES (?, ?)', (event_id, 'pending'))\n"
        "    return True\n",
        encoding="utf-8",
    )

    # Module B: completely separate background importer with NO call edge to booking_service,
    # also writing `bookings` table!
    (repo / "bg_importer.py").write_text(
        "def import_batch(conn, rows):\n"
        "    with conn:\n"
        "        for r in rows:\n"
        "            conn.execute('UPDATE bookings SET status = ? WHERE id = ?', ('pending', r))\n",
        encoding="utf-8",
    )

    # Module C: dynamic/opaque SQL writer touching `bookings` -> must surface as unresolved_writer!
    (repo / "admin_patch.py").write_text(
        "def raw_fix(conn, col, val):\n"
        "    conn.execute(f'UPDATE bookings SET {col} = ? WHERE id = 1', (val,))\n",
        encoding="utf-8",
    )

    # Module D: unrelated domain sharing the short function name `hold`!
    (repo / "inventory.py").write_text(
        "def hold(sku, qty):\n"
        "    return sku, qty\n",
        encoding="utf-8",
    )

    # Module E: fixture containing fake policy text
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "fake_rules.py").write_text(
        "RULE = 'Pending holds never count!'\n"
        "def hold():\n"
        "    return 0\n",
        encoding="utf-8",
    )

    # Module F: async read-await-write function -> unknown_atomicity
    (repo / "async_worker.py").write_text(
        "async def reserve_async(conn, fetch_remote):\n"
        "    conn.execute('SELECT status FROM bookings WHERE id = 1')\n"
        "    await fetch_remote()\n"
        "    conn.execute('UPDATE bookings SET status = ? WHERE id = 1', ('confirmed',))\n",
        encoding="utf-8",
    )

    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init multi-writer repo")
    return repo, tmp_path / "store"


def test_cross_file_shared_resource_discovery_and_unrelated_symbol_exclusion(multi_writer_repo):
    repo, store_dir = multi_writer_repo

    r_init = _run_v2(repo, store_dir, "init", "--json")
    assert r_init.returncode == 0, r_init.stderr
    d_init = json.loads(r_init.stdout)["data"]
    assert d_init["index"]["index_state"] == "current"
    assert d_init["index"]["python_files"] == 6

    # Record a rule bound ONLY to booking_service.py::hold
    rule = {
        "contract": 1,
        "event_id": "m2.rule.1",
        "claim_id": "booking.pending_counts",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Pending holds count against ordinary booking capacity.",
        "scope": "bookings table",
        "exception": "Staff previews use a separate pool.",
        "symbols": ["booking_service.py::hold"],
    }
    r_rec = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(rule))
    assert r_rec.returncode == 0, r_rec.stderr

    # Cold-session query on `bg_importer.py` (NO call edge to booking_service, NO mention of "holds"!)
    r_imp = _run_v2(repo, store_dir, "context", "--file", "bg_importer.py", "--query", "optimize batch import", "--json")
    assert r_imp.returncode == 0, r_imp.stderr
    p_imp = json.loads(r_imp.stdout)["data"]
    found_ids = [it["claim_id"] for it in p_imp["items"]]
    assert "booking.pending_counts" in found_ids, f"Expected shared-resource discovery, got {p_imp}"
    # Unresolved dynamic SQL writer in admin_patch.py MUST be surfaced in shared_writers and gaps!
    assert any(
        w["actor"] == "symbol:admin_patch.py::raw_fix" and w["resolution"] == "unknown"
        for w in p_imp["shared_writers"]
    )
    assert any("unresolved_writer:symbol:admin_patch.py::raw_fix" in g for g in p_imp["gaps"])

    # Unrelated `inventory.py::hold` shares the short name `hold` -> MUST NOT pull booking rule!
    r_inv = _run_v2(repo, store_dir, "context", "--file", "inventory.py", "--symbol", "inventory.py::hold", "--json")
    assert r_inv.returncode == 0
    assert json.loads(r_inv.stdout)["data"]["items"] == []

    # Check async read-await-write atomicity detection and file role tagging
    from omni_memory import config, gitmeta
    from omni_memory.store import V2Store, store_path_for_repo

    cfg = config.load_settings(store_dir=store_dir / "repos")
    # Re-open using exact OMNI_MEMORY_HOME path
    os.environ["OMNI_MEMORY_HOME"] = str(store_dir)
    db_path, _ = store_path_for_repo(repo)
    with V2Store(db_path, repo_root=repo) as st:
        scope = st.list_scopes()[0]
        async_node = st.get_node(scope.id, "symbol:async_worker.py::reserve_async")
        assert async_node is not None
        assert async_node["facts"]["atomicity"] == "unknown_atomicity"
        fix_node = st.get_node(scope.id, "file:fixtures/fake_rules.py")
        assert fix_node is not None
        assert fix_node["facts"]["file_role"] == "fixture"


def test_branch_and_worktree_scope_isolation(multi_writer_repo):
    repo, store_dir = multi_writer_repo
    assert _run_v2(repo, store_dir, "init", "--json").returncode == 0

    # Record a rule on branch `main`
    r_main = _run_v2(
        repo,
        store_dir,
        "record",
        "--stdin",
        "--direct-user",
        "--json",
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "main.ev.1",
            "claim_id": "main.only.rule",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Main branch rule on bookings.",
            "symbols": ["booking_service.py::hold"],
        }),
    )
    assert r_main.returncode == 0

    # Switch to a new branch `feature/experimental`
    _git(repo, "checkout", "-qb", "feature/experimental")
    assert _run_v2(repo, store_dir, "init", "--json").returncode == 0

    # Record a branch-specific rule on `feature/experimental`
    r_feat = _run_v2(
        repo,
        store_dir,
        "record",
        "--stdin",
        "--direct-user",
        "--json",
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "feat.ev.1",
            "claim_id": "feat.only.rule",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Experimental branch only rule.",
            "symbols": ["booking_service.py::hold"],
        }),
    )
    assert r_feat.returncode == 0

    # Context on feature/experimental must NOT leak main.only.rule (strict scope isolation!)
    ctx_feat = json.loads(_run_v2(repo, store_dir, "context", "--file", "booking_service.py", "--json").stdout)
    feat_ids = [it["claim_id"] for it in ctx_feat["data"]["items"]]
    assert "feat.only.rule" in feat_ids
    assert "main.only.rule" not in feat_ids

    # Switch back to main -> must NOT leak feat.only.rule!
    _git(repo, "checkout", "-q", "main")
    ctx_main = json.loads(_run_v2(repo, store_dir, "context", "--file", "booking_service.py", "--json").stdout)
    main_ids = [it["claim_id"] for it in ctx_main["data"]["items"]]
    assert "main.only.rule" in main_ids
    assert "feat.only.rule" not in main_ids


def test_syntax_error_marks_partial_and_unsupported_repo_stays_honest(tmp_path: Path):
    repo = tmp_path / "js_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")
    (repo / "app.js").write_text("export function hold(x) { return x + 1; }\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init js")
    store_dir = tmp_path / "store_js"

    # Unsupported language repo -> index_state == 'unsupported', conversational memory still works!
    r = _run_v2(repo, store_dir, "init", "--json")
    assert r.returncode == 0
    assert json.loads(r.stdout)["data"]["index"]["index_state"] == "unsupported"

    # Add a broken Python file -> index_state == 'partial' without crashing
    (repo / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    r2 = _run_v2(repo, store_dir, "init", "--json")
    assert r2.returncode == 0
    d2 = json.loads(r2.stdout)["data"]["index"]
    assert d2["parse_errors"] == 1
    assert d2["index_state"] == "partial"
