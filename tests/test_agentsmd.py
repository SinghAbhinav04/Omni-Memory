"""AGENTS.md is rewritten unattended — from the SessionStart hook, every capture,
every dashboard POST, and the watcher. So the splice has to be safe against a file
the user has edited by hand, which the START marker explicitly invites."""
from __future__ import annotations

from omni_memory import agentsmd
from omni_memory.store import Store


def _write(repo, body: str):
    (repo / "AGENTS.md").write_text(body, encoding="utf-8")


def test_preserves_user_content_around_the_block(repo):
    s = Store(repo)
    _write(repo, "# My rules\n\nAlways run the linter.\n")
    agentsmd.write(s, repo)
    out = (repo / "AGENTS.md").read_text()
    assert "Always run the linter." in out and agentsmd.START in out


def test_repeat_writes_do_not_duplicate_the_block(repo):
    s = Store(repo)
    _write(repo, "# My rules\n\nAlways run the linter.\n")
    for _ in range(3):
        agentsmd.write(s, repo)
    out = (repo / "AGENTS.md").read_text()
    assert out.count(agentsmd.START) == 1 and out.count(agentsmd.END) == 1
    assert "Always run the linter." in out


def test_orphaned_start_marker_does_not_eat_the_file(repo):
    """The regression: with `START in old and END in old` and two independent
    splits, deleting the END line meant run 1 appended a second block (two STARTs,
    one END at the bottom) and run 2 joined everything-before-the-first-START to
    everything-after-the-only-END — i.e. "". The user's prose vanished."""
    s = Store(repo)
    _write(repo, f"# My rules\n\nAlways run the linter.\n\n{agentsmd.START}\n"
                 "stale generated content\n\nKEEP THIS PARAGRAPH.\n")
    agentsmd.write(s, repo)
    agentsmd.write(s, repo)
    out = (repo / "AGENTS.md").read_text()
    assert "KEEP THIS PARAGRAPH." in out
    assert "Always run the linter." in out


def test_end_before_start_is_not_spliced(repo):
    """Markers in the wrong order are damage, not a block. Bail, don't guess."""
    s = Store(repo)
    _write(repo, f"{agentsmd.END}\nIMPORTANT USER TEXT\n{agentsmd.START}\n")
    agentsmd.write(s, repo)
    assert "IMPORTANT USER TEXT" in (repo / "AGENTS.md").read_text()


def test_unchanged_state_does_not_rewrite_the_file(repo):
    """The block carried a minute-resolution timestamp, so every SessionStart,
    capture, dashboard POST and watcher tick produced different bytes for
    identical content — permanent git diff noise on a tracked file."""
    s = Store(repo)
    agentsmd.write(s, repo)
    first = (repo / "AGENTS.md").read_text()
    agentsmd.write(s, repo)
    assert (repo / "AGENTS.md").read_text() == first


def test_plugin_manifests_match_the_package_version():
    """Marketplace clients gate updates on plugin.json, so drift pins plugin
    users to a stale engine (it sat 3 releases behind)."""
    import json
    from pathlib import Path
    from omni_memory import __version__
    rootdir = Path(__file__).resolve().parent.parent
    pj = json.loads((rootdir / ".claude-plugin" / "plugin.json").read_text())
    mj = json.loads((rootdir / ".claude-plugin" / "marketplace.json").read_text())
    assert pj["version"] == __version__
    assert mj["plugins"][0]["version"] == __version__
