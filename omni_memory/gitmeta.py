"""Minimal Git provenance, worktree/ref scoping, file inventory, and content hashing.

Retains only the hot-path essentials from V1: repository detection, canonical
Git common directory, worktree root, branch or detached commit ref, file
inventory, rename/dirty reconciliation, and direct byte hashing. Branch
archaeology is excluded from the hot path.
"""
from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


SKIP_DIRS = frozenset({
    ".git", ".omni-memory", "__pycache__", ".venv", "venv", "env",
    "node_modules", "dist", "build", "out", "target", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode",
    ".next", ".nuxt", ".cache", "coverage",
})


def _git(root: Path, *args: str, timeout: int = 15) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def is_repo(root: Path) -> bool:
    rc, out = _git(root, "rev-parse", "--is-inside-work-tree")
    return rc == 0 and out.strip() == "true"


def worktree_root(start: Optional[Path] = None) -> Path:
    p = (Path(start) if start else Path.cwd()).resolve()
    rc, out = _git(p, "rev-parse", "--show-toplevel")
    if rc == 0 and out.strip():
        return Path(out.strip()).resolve()
    return p


def git_common_dir(root: Path) -> Path:
    """Canonical Git common directory (shared across worktrees of the same repo)."""
    rc, out = _git(root, "rev-parse", "--git-common-dir")
    if rc == 0 and out.strip():
        raw = Path(out.strip())
        return (raw if raw.is_absolute() else (root / raw)).resolve()
    return root.resolve()


def repo_id_for(root: Path) -> str:
    """Stable repository identifier derived from canonical Git common dir."""
    common = git_common_dir(root)
    return hashlib.sha256(f"omni-memory:repo:v2:{common.as_posix()}".encode("utf-8")).hexdigest()[:24]


def current_ref(root: Path) -> str:
    """Branch name or `detached:<sha>` (never bare `HEAD`)."""
    if not is_repo(root):
        return "local"
    rc, out = _git(root, "symbolic-ref", "--short", "-q", "HEAD")
    if rc == 0 and out.strip():
        return out.strip()
    rc2, sha = _git(root, "rev-parse", "--short=12", "HEAD")
    if rc2 == 0 and sha.strip():
        return f"detached:{sha.strip()}"
    # Unborn repository (git init, no commits yet)
    rc3, sym = _git(root, "symbolic-ref", "--short", "HEAD")
    if rc3 == 0 and sym.strip():
        return sym.strip()
    return "unborn"


def head_commit(root: Path) -> str:
    if not is_repo(root):
        return ""
    rc, out = _git(root, "rev-parse", "HEAD")
    return out.strip() if rc == 0 else ""


def default_branch(root: Path) -> str:
    rc, ref = _git(root, "symbolic-ref", "refs/remotes/origin/HEAD")
    if rc == 0 and ref.strip():
        return ref.strip().rsplit("/", 1)[-1]
    for cand in ("main", "master"):
        rc2, _ = _git(root, "rev-parse", "--verify", "--quiet", cand)
        if rc2 == 0:
            return cand
    return "main"


def is_ancestor(root: Path, ancestor: str, descendant: str = "HEAD") -> bool:
    if not ancestor or not is_repo(root):
        return False
    rc, _ = _git(root, "merge-base", "--is-ancestor", ancestor, descendant)
    return rc == 0


def git_user(root: Path) -> str:
    _, name = _git(root, "config", "user.name")
    _, email = _git(root, "config", "user.email")
    name, email = name.strip(), email.strip()
    if name and email:
        return f"{name} <{email}>"
    return email or name or ""


def file_sha256(path: Path) -> str:
    """Direct SHA-256 of working-tree bytes. Distinguishes successive dirty edits."""
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def hash_paths(root: Path, rel_paths: Iterable[str]) -> dict[str, str]:
    """Hash actual working-tree bytes for each existing relative path."""
    out: dict[str, str] = {}
    for rel in rel_paths:
        norm = normalize_rel_path(rel, root)
        if not norm:
            continue
        p = root / norm
        if p.is_file():
            digest = file_sha256(p)
            if digest:
                out[norm] = digest
    return out


def normalize_rel_path(path_str: str, root: Path) -> Optional[str]:
    """Normalize a path inside `root` to POSIX relative form, rejecting escapes."""
    if not path_str:
        return None
    raw = Path(path_str)
    try:
        resolved = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
        rel = resolved.relative_to(root.resolve())
        return rel.as_posix()
    except ValueError:
        return None


def list_inventory(root: Path) -> list[str]:
    """Tracked and relevant non-ignored untracked files in POSIX relative form."""
    if is_repo(root):
        rc, out = _git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
        if rc == 0:
            files = []
            for entry in out.split("\0"):
                if not entry:
                    continue
                if (root / entry).is_file():
                    files.append(entry)
            return sorted(set(files))
    found: list[str] = []
    root_res = root.resolve()
    for p in root_res.rglob("*"):
        if not p.is_file():
            continue
        try:
            rel = p.relative_to(root_res)
        except ValueError:
            continue
        if SKIP_DIRS & set(rel.parts):
            continue
        found.append(rel.as_posix())
    return sorted(found)


@dataclass(frozen=True)
class WorkingTreeDelta:
    modified: tuple[str, ...]
    untracked: tuple[str, ...]
    deleted: tuple[str, ...]
    renames: tuple[tuple[str, str], ...]  # (old_path, new_path)

    @property
    def all_touched(self) -> set[str]:
        s = set(self.modified) | set(self.untracked) | set(self.deleted)
        for old, new in self.renames:
            s.add(old)
            s.add(new)
        return s


def working_tree_delta(root: Path, *, known_repo: Optional[bool] = None) -> WorkingTreeDelta:
    """Reconcile modified, untracked, deleted, and renamed paths via porcelain v1 -z."""
    if known_repo is False or (known_repo is None and not (root / ".git").exists() and not is_repo(root)):
        return WorkingTreeDelta((), (), (), ())
    rc, out = _git(root, "status", "--porcelain=v1", "-z", "-uall")
    if rc != 0 or not out:
        return WorkingTreeDelta((), (), (), ())
    modified: list[str] = []
    untracked: list[str] = []
    deleted: list[str] = []
    renames: list[tuple[str, str]] = []
    tokens = out.split("\0")
    i = 0
    while i < len(tokens):
        entry = tokens[i]
        i += 1
        if len(entry) < 4:
            continue
        xy = entry[:2]
        path = entry[3:]
        if "R" in xy or "C" in xy:
            old_path = tokens[i] if i < len(tokens) else ""
            i += 1
            if old_path:
                renames.append((old_path, path))
            else:
                modified.append(path)
        elif xy == "??":
            untracked.append(path)
        elif "D" in xy:
            deleted.append(path)
        else:
            modified.append(path)
    return WorkingTreeDelta(
        modified=tuple(sorted(set(modified))),
        untracked=tuple(sorted(set(untracked))),
        deleted=tuple(sorted(set(deleted))),
        renames=tuple(renames),
    )


@dataclass(frozen=True)
class RepoInfo:
    is_repo: bool
    worktree: Path
    common_dir: Path
    repo_id: str
    ref: str
    head: str


def probe_repo(start: Optional[Path] = None) -> RepoInfo:
    """Resolve worktree, git common dir, ref, and HEAD in a SINGLE git subprocess."""
    p = (Path(start) if start else Path.cwd()).resolve()
    rc, out = _git(
        p,
        "rev-parse",
        "--show-toplevel",
        "--git-common-dir",
        "--abbrev-ref",
        "HEAD",
    )
    if rc == 0:
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if len(lines) >= 2:
            wt = Path(lines[0]).resolve()
            raw_common = Path(lines[1])
            common = (raw_common if raw_common.is_absolute() else (p / raw_common)).resolve()
            # Read HEAD commit fast directly from git files when possible, fallback to rev-parse
            ref_raw = lines[2] if len(lines) >= 3 else ""
            head_sha = _fast_head_sha(wt, common)
            if ref_raw and ref_raw != "HEAD":
                ref = ref_raw
            elif head_sha:
                ref = f"detached:{head_sha[:12]}"
            else:
                ref = current_ref(wt)
            rid = hashlib.sha256(f"omni-memory:repo:v2:{common.as_posix()}".encode("utf-8")).hexdigest()[:24]
            return RepoInfo(is_repo=True, worktree=wt, common_dir=common, repo_id=rid, ref=ref, head=head_sha)
    # Fallback for unborn git repo or non-git directory
    wt = worktree_root(p)
    common = git_common_dir(wt)
    rid = hashlib.sha256(f"omni-memory:repo:v2:{common.as_posix()}".encode("utf-8")).hexdigest()[:24]
    return RepoInfo(
        is_repo=is_repo(wt),
        worktree=wt,
        common_dir=common,
        repo_id=rid,
        ref=current_ref(wt),
        head=head_commit(wt),
    )


def _fast_head_sha(worktree: Path, common_dir: Path) -> str:
    """Resolve HEAD commit SHA without spawning a subprocess when packed/loose ref is readable."""
    try:
        dot_git = worktree / ".git"
        if dot_git.is_file():
            txt = dot_git.read_text(encoding="utf-8").strip()
            git_dir = Path(txt.split(":", 1)[1].strip()) if txt.startswith("gitdir:") else common_dir
            if not git_dir.is_absolute():
                git_dir = (worktree / git_dir).resolve()
        else:
            git_dir = dot_git
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""
        content = head_file.read_text(encoding="utf-8").strip()
        if content.startswith("ref:"):
            ref_name = content.split(":", 1)[1].strip()
            loose = common_dir / ref_name
            if loose.is_file():
                return loose.read_text(encoding="utf-8").strip()
            packed = common_dir / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("#") or line.startswith("^"):
                        continue
                    parts = line.split()
                    if len(parts) == 2 and parts[1] == ref_name:
                        return parts[0]
            return ""
        if len(content) == 40:
            return content
    except OSError:
        pass
    return ""


def snapshot_token(
    root: Path,
    dirty_paths: Optional[Iterable[str]] = None,
    *,
    ref: Optional[str] = None,
    head: Optional[str] = None,
) -> str:
    """Compute a content-sensitive snapshot digest of HEAD + ref + dirty file bytes.

    HEAD + porcelain alone cannot distinguish two successive edits to an already
    dirty file, so we hash the actual bytes of every dirty file.
    """
    h_sha = head if head is not None else head_commit(root)
    r_name = ref if ref is not None else current_ref(root)
    h = hashlib.sha256()
    h.update(f"ref:{r_name}\nhead:{h_sha}\n".encode("utf-8"))
    if dirty_paths is None:
        delta = working_tree_delta(root)
        paths = sorted(delta.all_touched)
    else:
        paths = sorted(set(dirty_paths))
    for rel in paths:
        p = root / rel
        if p.is_file():
            h.update(f"M:{rel}:{file_sha256(p)}\n".encode("utf-8"))
        else:
            h.update(f"D:{rel}\n".encode("utf-8"))
    return h.hexdigest()[:32]
