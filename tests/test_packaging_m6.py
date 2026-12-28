"""M6 exit tests: verify V1 deletions, clean wheel/sdist contents, and installed CLI."""
from __future__ import annotations

import json
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

DELETED_V1_MODULES = [
    "serve.py", "systemmap.py", "healthmap.py", "graphbuild.py",
    "agentsmd.py", "digest.py", "artifacts.py", "identifier.py",
    "savings.py", "llm.py", "cleanup.py", "eviction.py",
    "team.py", "collector.py", "branch.py", "staleness.py",
    "session_memory.py", "inject.py", "witness.py", "install.py",
]


def test_v1_deleted_modules_and_static_assets_absent():
    pkg = REPO_ROOT / "omni_memory"
    for mod in DELETED_V1_MODULES:
        assert not (pkg / mod).exists(), f"V1 module still present: {mod}"
    assert not (pkg / "static").exists(), "V1 static/ directory must be deleted"
    assert not (pkg / "graph").exists(), "V1 graph/ directory must be deleted"
    assert not (REPO_ROOT / "setup.py").exists(), "Redundant setup.py must be deleted"
    assert not (REPO_ROOT / "PLAN.md").exists(), "V1 PLAN.md should be archived in git history"


def test_wheel_and_sdist_build_clean_and_exclude_non_package_files(tmp_path: Path):
    dist_dir = tmp_path / "dist"
    r = subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(dist_dir)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, f"build failed:\n{r.stdout}\n{r.stderr}"

    wheels = list(dist_dir.glob("omni_memory_agent-2.0.0-*.whl"))
    sdists = list(dist_dir.glob("omni_memory_agent-2.0.0.tar.gz"))
    assert len(wheels) == 1, f"Expected 1 wheel, got {wheels}"
    assert len(sdists) == 1, f"Expected 1 sdist, got {sdists}"

    # Inspect wheel contents
    with zipfile.ZipFile(wheels[0]) as zf:
        names = zf.namelist()
    assert any(n == "omni_memory/cli.py" for n in names)
    assert any(n == "omni_memory/skills/omni-memory/SKILL.md" for n in names)
    for forbidden in ("static/", "serve.py", "systemmap.py", "V2-BUILD-STATUS.md", "eval/", "reports/", "Omni-Memory-V2"):
        assert not any(forbidden in n for n in names), f"Forbidden entry {forbidden!r} found in wheel: {names}"

    # Inspect sdist contents
    with tarfile.open(sdists[0], "r:gz") as tf:
        snames = tf.getnames()
    for forbidden in ("static/", "serve.py", "V2-BUILD-STATUS.md", "eval/", "reports/"):
        assert not any(forbidden in n for n in snames), f"Forbidden entry {forbidden!r} found in sdist: {snames}"

    # Verify plugin shim `bin/omni-memory --version` works cleanly!
    shim = subprocess.run(
        [str(REPO_ROOT / "bin" / "omni-memory"), "--version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert shim.returncode == 0, shim.stderr
    assert "2.0.0" in shim.stdout
