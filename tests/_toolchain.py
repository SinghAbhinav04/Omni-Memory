"""Portable local TLA+ toolchain discovery for tests (no hardcoded developer paths).

Resolves `java` and `tla2tools.jar` strictly from environment variables
(`OMNI_MEMORY_JAVA`, `OMNI_MEMORY_TLA_JAR`) or `PATH` (`java`).
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

import pytest


def resolve_java_bin() -> Optional[Path]:
    env_java = os.environ.get("OMNI_MEMORY_JAVA")
    if env_java:
        p = Path(env_java).expanduser()
        if p.is_file():
            return p.resolve()
    found = shutil.which("java")
    if found:
        try:
            r = subprocess.run([found, "-version"], capture_output=True, timeout=5)
            if r.returncode == 0:
                return Path(found).resolve()
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def resolve_tla_jar() -> Optional[Path]:
    env_jar = os.environ.get("OMNI_MEMORY_TLA_JAR")
    if env_jar:
        p = Path(env_jar).expanduser()
        if p.is_file():
            return p.resolve()
    return None


def require_tlc_toolchain() -> tuple[Path, Path]:
    java = resolve_java_bin()
    jar = resolve_tla_jar()
    if java is None or jar is None:
        pytest.skip(
            "Local TLA+ toolchain not configured (set OMNI_MEMORY_JAVA and OMNI_MEMORY_TLA_JAR to run real TLC tests)."
        )
    return java, jar
