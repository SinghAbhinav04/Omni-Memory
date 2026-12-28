"""M3 exit tests: Claude Code & Codex payload replay, authenticated speaker turns, install/remove."""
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
def adapter_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "founder@example.com")
    _git(repo, "config", "user.name", "Founder")
    (repo / "booking.py").write_text(
        "def hold(conn):\n"
        "    conn.execute('INSERT INTO bookings(status) VALUES (?)', ('pending',))\n",
        encoding="utf-8",
    )
    (repo / "importer.py").write_text(
        "def import_rows(conn):\n"
        "    conn.execute('UPDATE bookings SET status = ? WHERE id = 1', ('pending',))\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init")
    return repo, tmp_path / "store"


def test_claude_and_codex_payload_replay_with_authenticated_turn_and_fresh_session(adapter_repo):
    repo, store_dir = adapter_repo
    assert _run_v2(repo, store_dir, "init", "--json").returncode == 0

    # 1. Claude SessionStart returns concise static instruction, no unrelated facts
    r_start = _run_v2(
        repo, store_dir, "hook", "claude", "SessionStart",
        stdin_text=json.dumps({"session_id": "s1", "hook_event_name": "SessionStart"}),
    )
    assert r_start.returncode == 0
    d_start = json.loads(r_start.stdout)["data"]
    assert "Omni-Memory V2 Host Contract" in d_start["instruction"]
    assert d_start["capabilities"]["provider_budget"] == 0

    # 2. Claude UserPromptSubmit registers authenticated founder turn
    r_prompt = _run_v2(
        repo, store_dir, "hook", "claude", "UserPromptSubmit",
        stdin_text=json.dumps({
            "session_id": "s1",
            "turn_ref": "s1.turn.4",
            "prompt": "Ordinary bookings include pending holds, and staff previews use a separate pool.",
        }),
    )
    assert r_prompt.returncode == 0
    assert json.loads(r_prompt.stdout)["data"]["checker_launched"] is False

    # 3. Host agent records the rule WITH the authenticated turn_ref -> elevates to user_stated!
    rec_auth = {
        "contract": 1,
        "event_id": "s1.ev.4",
        "turn_ref": "s1.turn.4",
        "claim_id": "booking.holds",
        "expected_version": 0,
        "kind": "rule",
        "wording": "Ordinary bookings include pending holds in capacity.",
        "source_quote": "Ordinary bookings include pending holds, and staff previews use a separate pool.",
        "scope": "ordinary bookings",
        "exception": "Staff previews use a separate pool.",
        "symbols": ["booking.py::hold"],
    }
    r_rec = _run_v2(repo, store_dir, "record", "--stdin", "--json", stdin_text=json.dumps(rec_auth))
    assert r_rec.returncode == 0, r_rec.stderr
    d_rec = json.loads(r_rec.stdout)["data"]
    assert d_rec["authority"] == "user_stated"
    assert d_rec["state"] == "active"

    # 4. Agent tries to self-elevate with an unauthenticated/fabricated turn_ref -> stays inferred/candidate!
    rec_fake = {
        "contract": 1,
        "event_id": "s1.ev.fake",
        "turn_ref": "fabricated.turn.999",
        "claim_id": "booking.agent_guess",
        "expected_version": 0,
        "kind": "rule",
        "wording": "All pools are completely independent.",
        "source_quote": "All pools are completely independent.",
        "symbols": ["booking.py::hold"],
    }
    r_fake = _run_v2(repo, store_dir, "record", "--stdin", "--json", stdin_text=json.dumps(rec_fake))
    assert r_fake.returncode == 0
    d_fake = json.loads(r_fake.stdout)["data"]
    assert d_fake["authority"] == "inferred"
    assert d_fake["state"] == "candidate"

    # 5. Completely fresh Codex session edits `importer.py` via `apply_patch` ->
    #    PreToolUse decodes the patch path WITHOUT executing it and surfaces booking.holds!
    patch_cmd = (
        "apply_patch <<'EOF'\n"
        "*** Begin Patch\n"
        "*** Update File: importer.py\n"
        "@@\n"
        "-    conn.execute('UPDATE bookings SET status = ? WHERE id = 1', ('pending',))\n"
        "+    conn.execute('UPDATE bookings SET status = ? WHERE id = 1', ('confirmed',))\n"
        "*** End Patch\n"
        "EOF\n"
    )
    r_pre = _run_v2(
        repo, store_dir, "hook", "codex", "PreToolUse",
        stdin_text=json.dumps({
            "session_id": "codex-fresh-2",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch_cmd},
        }),
    )
    assert r_pre.returncode == 0
    d_pre = json.loads(r_pre.stdout)["data"]
    assert d_pre["delivered"] is True
    assert d_pre["blocks"][0]["file"] == "importer.py"
    surfaced = [it["claim_id"] for it in d_pre["blocks"][0]["context"]["items"]]
    assert "booking.holds" in surfaced
    assert d_pre["blocks"][0]["context"]["items"][0]["exception"] == "Staff previews use a separate pool."

    # Repeating identical PreToolUse in the same session deduplicates delivery!
    r_pre2 = _run_v2(
        repo, store_dir, "hook", "codex", "PreToolUse",
        stdin_text=json.dumps({
            "session_id": "codex-fresh-2",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch_cmd},
        }),
    )
    assert json.loads(r_pre2.stdout)["data"]["delivered"] is False
    assert "importer.py" in json.loads(r_pre2.stdout)["data"]["deduplicated_files"]


def test_reversible_project_local_adapter_install_and_remove_preserves_existing_hooks(adapter_repo):
    repo, store_dir = adapter_repo
    assert _run_v2(repo, store_dir, "init", "--json").returncode == 0

    # Pre-existing user hook in .claude/settings.local.json must be preserved!
    claude_dir = repo / ".claude"
    claude_dir.mkdir()
    settings_path = claude_dir / "settings.local.json"
    settings_path.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-custom-linter"}]}]}}),
        encoding="utf-8",
    )

    # Dry-run preview does not mutate file
    before = settings_path.read_text(encoding="utf-8")
    r_dry = _run_v2(repo, store_dir, "init", "--host", "claude", "--dry-run", "--json")
    assert r_dry.returncode == 0
    assert settings_path.read_text(encoding="utf-8") == before

    # Install claude adapter twice -> no duplicate V2 hooks, custom linter preserved!
    assert _run_v2(repo, store_dir, "init", "--host", "claude", "--json").returncode == 0
    assert _run_v2(repo, store_dir, "init", "--host", "claude", "--json").returncode == 0
    installed = json.loads(settings_path.read_text(encoding="utf-8"))
    pre_cmds = json.dumps(installed["hooks"]["PreToolUse"])
    assert "my-custom-linter" in pre_cmds
    assert pre_cmds.count("omni-memory hook claude PreToolUse") == 1

    # Remove claude adapter -> removes V2 hooks, keeps custom linter!
    r_rm = _run_v2(repo, store_dir, "init", "--host", "claude", "--remove", "--json")
    assert r_rm.returncode == 0
    after_rm = json.loads(settings_path.read_text(encoding="utf-8"))
    assert "my-custom-linter" in json.dumps(after_rm["hooks"]["PreToolUse"])
    assert "omni-memory hook" not in json.dumps(after_rm)

    # Codex install & remove
    assert _run_v2(repo, store_dir, "init", "--host", "codex", "--json").returncode == 0
    assert (repo / ".codex" / "hooks.json").is_file()
    assert (repo / ".codex" / "OMNI-MEMORY.md").is_file()
    assert _run_v2(repo, store_dir, "init", "--host", "codex", "--remove", "--json").returncode == 0
    assert not (repo / ".codex" / "hooks.json").exists()
    assert not (repo / ".codex" / "OMNI-MEMORY.md").exists()


def test_stale_v1_hook_emits_upgrade_notice_once_and_exits_zero(adapter_repo):
    repo, store_dir = adapter_repo
    r1 = _run_v2(repo, store_dir, "hook", "inject", stdin_text='{"prompt":"old v1 transcript"}')
    assert r1.returncode == 0
    assert "legacy V1 hook" in r1.stderr

    # Second call stays silent (emitted once)
    r2 = _run_v2(repo, store_dir, "hook", "inject", stdin_text='{"prompt":"old v1 transcript"}')
    assert r2.returncode == 0
    assert r2.stderr == ""
