"""M1 exit tests: vertical slice, two-process retrieval, V1 read-only import & rollback."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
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
def demo_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "founder@example.com")
    _git(repo, "config", "user.name", "Founder")
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "initial")
    store_dir = tmp_path / "private_store"
    return repo, store_dir


def test_two_process_delivery_and_receipt_revalidation(demo_repo: tuple[Path, Path]):
    repo, store_dir = demo_repo

    # Process 1: init (idempotent)
    r1 = _run_v2(repo, store_dir, "init", "--json")
    assert r1.returncode == 0, r1.stderr
    p1 = json.loads(r1.stdout)
    assert p1["contract"] == 1
    assert p1["data"]["repo_id"]
    assert not (repo / ".omni-memory").exists()  # private store lives outside repo!

    # Process 2: record explicit rule with exception
    record_payload = {
        "contract": 1,
        "event_id": "sess-1.turn-4",
        "turn_ref": "sess-1.4",
        "claim_id": "booking.capacity",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Pending holds and confirmed bookings together must never exceed capacity.",
        "source_quote": "Pending holds count against capacity too.",
        "scope": "one booking pool, measured in seats",
        "exception": "Staff previews use a separate pool.",
        "symbols": ["booking.py::hold"],
        "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
        "requests_model": True,
    }
    r2 = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(record_payload))
    assert r2.returncode == 0, r2.stderr
    p2 = json.loads(r2.stdout)
    assert p2["data"]["claim_id"] == "booking.capacity"
    assert p2["data"]["version"] == 1
    assert p2["data"]["authority"] == "user_stated"
    assert p2["data"]["state"] == "active"

    # Idempotent replay with identical payload returns receipt without error
    r2_dup = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(record_payload))
    assert r2_dup.returncode == 0
    assert json.loads(r2_dup.stdout)["data"]["idempotent_replay"] is True

    # Conflicting bytes for same event_id returns exit code 2
    bad_dup = {**record_payload, "wording": "Different wording"}
    r2_conflict = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(bad_dup))
    assert r2_conflict.returncode == 2
    assert json.loads(r2_conflict.stdout)["data"]["error"] == "idempotency_conflict"

    # Process 3 (completely fresh process): retrieve context for booking.py
    r3 = _run_v2(repo, store_dir, "context", "--file", "booking.py", "--query", "modify hold", "--json")
    assert r3.returncode == 0, r3.stderr
    p3 = json.loads(r3.stdout)
    items = p3["data"]["items"]
    assert len(items) == 1
    assert items[0]["claim_id"] == "booking.capacity"
    assert items[0]["exception"] == "Staff previews use a separate pool."
    assert items[0]["establishes_impl_behavior"] is False  # unchecked -> never false assurance!
    receipt = p3["data"]["receipt"]
    assert receipt.startswith("rcpt_")

    # Revalidate receipt while clean -> valid
    r4 = _run_v2(repo, store_dir, "context", "--receipt", receipt, "--json")
    assert r4.returncode == 0
    assert json.loads(r4.stdout)["data"]["valid"] is True

    # Edit booking.py without committing (dirty edit) -> receipt revalidation detects change!
    (repo / "booking.py").write_text(
        "def hold(confirmed, pending, capacity):\n"
        "    if confirmed + pending < capacity:\n"
        "        return confirmed, pending + 1\n"
        "    return confirmed, pending\n",
        encoding="utf-8",
    )
    r5 = _run_v2(repo, store_dir, "context", "--receipt", receipt, "--json")
    assert r5.returncode == 0
    p5 = json.loads(r5.stdout)
    assert p5["data"]["valid"] is False
    assert any("file_changed:booking.py" in m for m in p5["data"]["mismatches"])


def test_reserved_fields_hypotheticals_disputes_and_secrets(demo_repo: tuple[Path, Path]):
    repo, store_dir = demo_repo
    assert _run_v2(repo, store_dir, "init", "--json").returncode == 0

    # Reserved field rejected
    bad = {
        "contract": 1,
        "event_id": "ev-reserved",
        "claim_id": "x.y",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Force authority",
        "authority": "project_contract",
    }
    r_bad = _run_v2(repo, store_dir, "record", "--stdin", "--json", stdin_text=json.dumps(bad))
    assert r_bad.returncode == 2
    assert json.loads(r_bad.stdout)["data"]["error"] == "reserved_fields_forbidden"

    # Hypothetical question never becomes active rule
    hyp = {
        "contract": 1,
        "event_id": "ev-hyp",
        "claim_id": "booking.preview_q",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Could staff previews ignore limits?",
        "source_quote": "Could staff previews ignore limits?",
        "symbols": ["booking.py::hold"],
    }
    r_hyp = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(hyp))
    assert r_hyp.returncode == 0
    d_hyp = json.loads(r_hyp.stdout)["data"]
    assert d_hyp["kind"] == "hypothesis"
    assert d_hyp["state"] == "candidate"

    # Secret redacted before persistence
    fake_tok = "sk-" + "abcdef1234567890abcdef"
    sec = {
        "contract": 1,
        "event_id": "ev-sec",
        "claim_id": "auth.note",
        "expected_version": 0,
        "kind": "observation",
        "wording": f"Uses token {fake_tok} for local test",
        "symbols": ["booking.py::hold"],
    }
    r_sec = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(sec))
    assert r_sec.returncode == 0
    assert "secret_redacted_from_wording" in json.loads(r_sec.stdout)["warnings"]
    r_det = _run_v2(repo, store_dir, "context", "--claim", "auth.note", "--json")
    assert fake_tok not in r_det.stdout
    assert "[REDACTED_SECRET]" in r_det.stdout

    # Concurrent disagreement becomes disputed instead of silent overwrite
    base_rule = {
        "contract": 1,
        "event_id": "ev-base",
        "claim_id": "booking.rule",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Pending holds count toward capacity.",
        "symbols": ["booking.py::hold"],
    }
    assert _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(base_rule)).returncode == 0
    conflict_rule = {
        "contract": 1,
        "event_id": "ev-conflict",
        "claim_id": "booking.rule",
        "expected_version": 0,  # stale CAS -> concurrent proposal!
        "kind": "rule",
        "wording": "Exclude pending holds from capacity.",
        "symbols": ["booking.py::hold"],
        "distinguishing_case": "One seat remains with one pending hold. Can another user hold?",
    }
    r_conf = _run_v2(repo, store_dir, "record", "--stdin", "--direct-user", "--json", stdin_text=json.dumps(conflict_rule))
    assert r_conf.returncode == 0
    d_conf = json.loads(r_conf.stdout)["data"]
    assert d_conf["state"] == "disputed"
    assert d_conf["version"] == 2
    # Original active v1 survives!
    r_ctx = _run_v2(repo, store_dir, "context", "--file", "booking.py", "--json")
    items = json.loads(r_ctx.stdout)["data"]["items"]
    states = {(it["claim_id"], it["version"]): it["state"] for it in items}
    assert states[("booking.rule", 1)] == "active"
    assert states[("booking.rule", 2)] == "disputed"


def test_v1_readonly_migration_idempotent_and_rollback(demo_repo: tuple[Path, Path]):
    repo, store_dir = demo_repo
    # Create an authentic V1 SQLite store matching V1 SCHEMA (so test stays self-contained after M6)
    v1_dir = repo / ".omni-memory"
    v1_dir.mkdir(exist_ok=True)
    v1_db_path = v1_dir / "omni.db"
    conn = sqlite3.connect(str(v1_db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE memory(
          id TEXT PRIMARY KEY, branch TEXT, kind TEXT, text TEXT,
          files TEXT, symbols TEXT, commit_range TEXT,
          created REAL, updated REAL, status TEXT, confidence REAL,
          source TEXT, supersedes_id TEXT, evidence TEXT DEFAULT 'stated',
          stale INTEGER DEFAULT 0, stale_since REAL, stale_files TEXT,
          blob_shas TEXT, protected INTEGER DEFAULT 0, author TEXT,
          observed INTEGER DEFAULT 0, unbound INTEGER DEFAULT 0,
          noise_exempt INTEGER DEFAULT 0, uses INTEGER DEFAULT 0
        );
        CREATE TABLE conflicts(
          id INTEGER PRIMARY KEY AUTOINCREMENT, a TEXT, b TEXT, anchor TEXT,
          created REAL, resolved INTEGER DEFAULT 0
        );
        """
    )
    rows = [
        ("v1_prot_001", "main", "decision", "Never charge payment before booking row commits.",
         json.dumps(["booking.py"]), json.dumps(["booking.py::hold"]), "", 1700000001.0, 1700000001.0,
         "active", 0.9, "session", None, "verified", 1, "Founder <founder@example.com>"),
        ("v1_obs_002", "main", "flow", "Hold creates pending reservation in booking.py.",
         json.dumps(["booking.py"]), json.dumps([]), "", 1700000002.0, 1700000002.0,
         "active", 0.8, "session", None, "stated", 0, "Dev <dev@example.com>"),
        ("v1_old_003", "main", "gotcha", "Old superseded retry behavior.",
         json.dumps(["booking.py"]), json.dumps([]), "", 1700000003.0, 1700000003.0,
         "superseded", 0.7, "session", "v1_prot_001", "stated", 0, "Dev <dev@example.com>"),
        ("v1_feat_004", "feature/previews", "decision", "Feature branch preview rule.",
         json.dumps(["missing_file.py"]), json.dumps([]), "", 1700000004.0, 1700000004.0,
         "active", 0.8, "session", None, "stated", 1, "Founder <founder@example.com>"),
    ]
    conn.executemany(
        "INSERT INTO memory(id, branch, kind, text, files, symbols, commit_range, created, updated, "
        "status, confidence, source, supersedes_id, evidence, protected, author) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.execute(
        "INSERT INTO conflicts(a, b, anchor, created, resolved) VALUES (?, ?, ?, ?, 0)",
        ("v1_prot_001", "v1_obs_002", "booking.py", 1700000005.0),
    )
    conn.commit()
    conn.close()

    # Add a V1 AGENTS.md with human content + managed block to test preview
    (repo / "AGENTS.md").write_text(
        "# Human guide\nKeep this section.\n\n"
        "<!-- OMNI-MEMORY:START — auto-generated -->\nOld V1 block\n<!-- OMNI-MEMORY:END -->\n",
        encoding="utf-8",
    )

    sha_before = hashlib.sha256(v1_db_path.read_bytes()).hexdigest()

    # Dry run first
    r_dry = _run_v2(repo, store_dir, "init", "--import-v1", str(v1_db_path), "--dry-run", "--json")
    assert r_dry.returncode == 0, r_dry.stderr
    d_dry = json.loads(r_dry.stdout)["data"]["v1_migration"]
    assert d_dry["dry_run"] is True
    assert d_dry["preview"]["total_rows"] == 4
    assert d_dry["preview"]["protected_count"] == 2
    assert d_dry["preview"]["unresolved_conflicts"] == 1
    assert d_dry["agents_md_preview"]["action"] == "preview_remove_v1_block"
    assert "Keep this section." in d_dry["agents_md_preview"]["preview_after"]

    # First real import
    r_imp1 = _run_v2(repo, store_dir, "init", "--import-v1", str(v1_db_path), "--json")
    assert r_imp1.returncode == 0, r_imp1.stderr
    m1 = json.loads(r_imp1.stdout)["data"]["v1_migration"]
    assert m1["source_rows"] == 4
    assert m1["accounted_rows"] == 4
    assert m1["imported_new"] == 4
    assert m1["protected_preserved"] == 2
    assert m1["unresolved_conflicts_preserved"] == 1
    assert m1["rollback"]["v1_store_untouched"] is True

    # V1 DB untouched!
    sha_after_1 = hashlib.sha256(v1_db_path.read_bytes()).hexdigest()
    assert sha_after_1 == sha_before

    # Second import -> ZERO duplicates!
    r_imp2 = _run_v2(repo, store_dir, "init", "--import-v1", str(v1_db_path), "--json")
    assert r_imp2.returncode == 0, r_imp2.stderr
    m2 = json.loads(r_imp2.stdout)["data"]["v1_migration"]
    assert m2["imported_new"] == 0
    assert m2["already_imported"] == 4
    assert m2["protected_preserved"] == 2
    assert hashlib.sha256(v1_db_path.read_bytes()).hexdigest() == sha_before

    # Verify superseded row was NOT resurrected and protected flag is preserved
    r_exp = _run_v2(repo, store_dir, "context", "--export", "--json")
    assert r_exp.returncode == 0
    exp_claims = json.loads(r_exp.stdout)["data"]["claims"]
    by_legacy = {c["conditions"]["legacy_meta"]["legacy_id"]: c for c in exp_claims}
    assert by_legacy["v1_prot_001"]["pinned"] is True
    assert by_legacy["v1_prot_001"]["authority"] == "legacy"
    assert by_legacy["v1_prot_001"]["state"] == "candidate"  # never unearned formal authority
    assert by_legacy["v1_old_003"]["state"] == "retired"  # not resurrected!
    assert "v1_feat_004" not in by_legacy  # isolated to feature/previews branch!

    # V1 AGENTS.md itself was NOT modified (preview only)
    assert "<!-- OMNI-MEMORY:START" in (repo / "AGENTS.md").read_text(encoding="utf-8")


def test_retired_v1_commands_return_actionable_guidance(demo_repo: tuple[Path, Path]):
    repo, store_dir = demo_repo
    for cmd in ("bind", "inject", "recall", "remember", "doctor", "ui"):
        r = _run_v2(repo, store_dir, cmd, "--json")
        assert r.returncode == 2
        payload = json.loads(r.stdout)
        assert payload["data"]["error"] == "retired_v1_command"
        assert payload["data"]["guidance"]
