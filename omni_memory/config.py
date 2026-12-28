"""Local user-owned configuration for Omni-Memory V2.

Settings are read strictly from explicit CLI flags, environment variables, or
the user-owned settings file in the application data directory. Repository files
must NEVER select an executable (Java, TLA+ JAR, or shell command).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Optional


DEFAULT_CONTEXT_CHARS = 1600
DEFAULT_HEAP_MB = 512
DEFAULT_WORKER_JOB_SECONDS = 30
DEFAULT_REPO_HOUR_SECONDS = 120
DEFAULT_IDLE_WORKER_SECONDS = 15
DEFAULT_DEBOUNCE_SECONDS = 2.0
DEFAULT_RECEIPT_TTL_MS = 30 * 60 * 1000  # 30 minutes


def default_data_root() -> Path:
    """Private per-user application data root outside repository source control."""
    env_home = os.environ.get("OMNI_MEMORY_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "omni-memory").resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return (Path(xdg).expanduser() / "omni-memory").resolve()
    return (Path.home() / ".local" / "share" / "omni-memory").resolve()


def user_settings_path(data_root: Optional[Path] = None) -> Path:
    base = data_root or default_data_root()
    return base / "settings.json"


class Settings:
    __slots__ = (
        "data_root", "store_dir", "java_path", "tla_jar", "max_heap_mb",
        "worker_job_seconds", "repo_hour_seconds", "idle_worker_seconds",
        "context_chars", "allow_background_worker",
    )

    def __init__(
        self,
        data_root: Path,
        store_dir: Optional[Path] = None,
        java_path: Optional[Path] = None,
        tla_jar: Optional[Path] = None,
        max_heap_mb: int = DEFAULT_HEAP_MB,
        worker_job_seconds: int = DEFAULT_WORKER_JOB_SECONDS,
        repo_hour_seconds: int = DEFAULT_REPO_HOUR_SECONDS,
        idle_worker_seconds: int = DEFAULT_IDLE_WORKER_SECONDS,
        context_chars: int = DEFAULT_CONTEXT_CHARS,
        allow_background_worker: bool = True,
    ) -> None:
        self.data_root = data_root
        self.store_dir = store_dir
        self.java_path = java_path
        self.tla_jar = tla_jar
        self.max_heap_mb = max_heap_mb
        self.worker_job_seconds = worker_job_seconds
        self.repo_hour_seconds = repo_hour_seconds
        self.idle_worker_seconds = idle_worker_seconds
        self.context_chars = context_chars
        self.allow_background_worker = allow_background_worker

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "data_root": str(self.data_root),
            "store_dir": str(self.store_dir) if self.store_dir else None,
            "java_path": str(self.java_path) if self.java_path else None,
            "tla_jar": str(self.tla_jar) if self.tla_jar else None,
            "max_heap_mb": self.max_heap_mb,
            "worker_job_seconds": self.worker_job_seconds,
            "repo_hour_seconds": self.repo_hour_seconds,
            "context_chars": self.context_chars,
            "provider_budget": 0,
        }


def _safe_int(val: Any, default: int, minimum: int = 1) -> int:
    try:
        parsed = int(val)
        return parsed if parsed >= minimum else default
    except (TypeError, ValueError):
        return default


def _opt_path(val: Any) -> Optional[Path]:
    if not val:
        return None
    p = Path(str(val)).expanduser()
    return p.resolve() if p.is_absolute() else p.resolve()


def load_settings(
    *,
    store_dir: Optional[str | Path] = None,
    tla_jar: Optional[str | Path] = None,
    java_path: Optional[str | Path] = None,
    max_heap_mb: Optional[int] = None,
    worker_job_seconds: Optional[int] = None,
    repo_hour_seconds: Optional[int] = None,
    context_chars: Optional[int] = None,
) -> Settings:
    """Resolve settings strictly from CLI > env > user-owned settings.json > defaults."""
    data_root = default_data_root()
    file_cfg: dict[str, Any] = {}
    sp = user_settings_path(data_root)
    if sp.is_file():
        try:
            raw = json.loads(sp.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                file_cfg = raw
        except (OSError, json.JSONDecodeError):
            file_cfg = {}

    resolved_store = _opt_path(
        store_dir or os.environ.get("OMNI_MEMORY_STORE_DIR") or file_cfg.get("store_dir")
    )
    resolved_jar = _opt_path(
        tla_jar or os.environ.get("OMNI_MEMORY_TLA_JAR") or file_cfg.get("tla_jar")
    )
    resolved_java = _opt_path(
        java_path or os.environ.get("OMNI_MEMORY_JAVA") or file_cfg.get("java_path")
    )
    heap = _safe_int(
        max_heap_mb
        if max_heap_mb is not None
        else (os.environ.get("OMNI_MEMORY_MAX_HEAP_MB") or file_cfg.get("max_heap_mb")),
        DEFAULT_HEAP_MB,
        minimum=64,
    )
    job_sec = _safe_int(
        worker_job_seconds
        if worker_job_seconds is not None
        else (os.environ.get("OMNI_MEMORY_WORKER_SECONDS") or file_cfg.get("worker_job_seconds")),
        DEFAULT_WORKER_JOB_SECONDS,
        minimum=1,
    )
    hour_sec = _safe_int(
        repo_hour_seconds
        if repo_hour_seconds is not None
        else (os.environ.get("OMNI_MEMORY_REPO_HOUR_SECONDS") or file_cfg.get("repo_hour_seconds")),
        DEFAULT_REPO_HOUR_SECONDS,
        minimum=5,
    )
    ctx_chars = _safe_int(
        context_chars
        if context_chars is not None
        else (os.environ.get("OMNI_MEMORY_CONTEXT_CHARS") or file_cfg.get("context_chars")),
        DEFAULT_CONTEXT_CHARS,
        minimum=200,
    )
    bg_env = os.environ.get("OMNI_MEMORY_NO_BACKGROUND", "").strip().lower()
    allow_bg = bg_env not in ("1", "true", "yes") and bool(file_cfg.get("allow_background_worker", True))

    return Settings(
        data_root=data_root,
        store_dir=resolved_store,
        java_path=resolved_java,
        tla_jar=resolved_jar,
        max_heap_mb=heap,
        worker_job_seconds=job_sec,
        repo_hour_seconds=hour_sec,
        context_chars=ctx_chars,
        allow_background_worker=allow_bg,
    )
