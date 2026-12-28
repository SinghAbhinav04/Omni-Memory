"""Minimal Git provenance, worktree/ref scoping, file inventory, and content hashing.

Retains only the hot-path essentials from V1: repository detection, canonical
Git common directory, worktree root, branch or detached commit ref, file
inventory, rename/dirty reconciliation, and direct byte hashing. Branch
archaeology is excluded from the hot path.
"""
from __future__ import annotations

import hashlib
import os
import unicodedata
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Iterable, Optional


SKIP_DIRS = frozenset({
    ".git", ".omni-memory", "__pycache__", ".venv", "venv", "env",
    "node_modules", "dist", "build", "out", "target", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode",
    ".next", ".nuxt", ".cache", "coverage",
})


def _git(root: Path, *args: str, timeout: int = 15) -> tuple[int, str]:
    import subprocess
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


def _canonicalize_on_disk_rel(root_res: Path, rel_parts: tuple[str, ...]) -> str:
    """Resolve actual on-disk case & Unicode NFC normalization for existing paths on macOS/APFS (C4-14)."""
    cur = root_res
    out_parts: list[str] = []
    for part in rel_parts:
        chosen = unicodedata.normalize("NFC", part)
        try:
            if cur.is_dir():
                entries = os.listdir(cur)
                if chosen in entries:
                    pass
                elif part in entries:
                    chosen = unicodedata.normalize("NFC", part)
                else:
                    part_cf = unicodedata.normalize("NFC", part).casefold()
                    for ent in entries:
                        ent_nfc = unicodedata.normalize("NFC", ent)
                        if ent_nfc.casefold() == part_cf:
                            chosen = ent_nfc
                            break
        except OSError:
            pass
        out_parts.append(chosen)
        cur = cur / chosen
    return "/".join(out_parts)


def normalize_rel_path(path_str: str, root: Path) -> Optional[str]:
    """Normalize a path inside `root` to POSIX relative form, rejecting escapes and canonicalizing case/NFC (C4-14 / C4-22a)."""
    if not path_str:
        return None
    root_res = root.resolve()
    raw = Path(path_str)
    try:
        candidate = raw if raw.is_absolute() else (root_res / raw)
        resolved = candidate.resolve()
        rel_resolved = resolved.relative_to(root_res)
    except ValueError:
        return None
    # C4-22a & C-R5-09: Preserve in-repo symlink paths (e.g. `alias_db.py -> real_db.py`) when BOTH
    # the symlink path and its resolved target stay inside `root_res` (including macOS `/tmp -> /private/tmp`!).
    try:
        cand_parent_res = candidate.parent.resolve()
        unfollowed_abs = cand_parent_res / candidate.name
        rel_unfollowed = unfollowed_abs.relative_to(root_res)
        if unfollowed_abs.is_symlink() or any(
            (root_res.joinpath(*rel_unfollowed.parts[: i + 1])).is_symlink()
            for i in range(len(rel_unfollowed.parts))
        ):
            return _canonicalize_on_disk_rel(root_res, rel_unfollowed.parts)
    except (ValueError, OSError):
        pass
    return _canonicalize_on_disk_rel(root_res, rel_resolved.parts)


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


class WorkingTreeDelta:
    __slots__ = ("modified", "untracked", "deleted", "renames")

    def __init__(
        self,
        modified: tuple[str, ...],
        untracked: tuple[str, ...],
        deleted: tuple[str, ...],
        renames: tuple[tuple[str, str], ...],
    ) -> None:
        self.modified = modified
        self.untracked = untracked
        self.deleted = deleted
        self.renames = renames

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


class RepoInfo:
    __slots__ = ("is_repo", "worktree", "common_dir", "repo_id", "ref", "head")

    def __init__(
        self,
        is_repo: bool,
        worktree: Path,
        common_dir: Path,
        repo_id: str,
        ref: str,
        head: str,
    ) -> None:
        self.is_repo = is_repo
        self.worktree = worktree
        self.common_dir = common_dir
        self.repo_id = repo_id
        self.ref = ref
        self.head = head


def _fast_probe_git_dirs(start: Path) -> Optional[tuple[Path, Path, Path]]:
    """Walk upward to locate `(worktree, git_dir, common_dir)` in pure Python (0 subprocesses)."""
    cur = start.resolve()
    for cand in (cur, *cur.parents):
        dot_git = cand / ".git"
        if dot_git.is_dir():
            return cand, dot_git, dot_git
        if dot_git.is_file():
            try:
                txt = dot_git.read_text(encoding="utf-8").strip()
                if txt.startswith("gitdir:"):
                    raw_gd = Path(txt.split(":", 1)[1].strip())
                    gd = (raw_gd if raw_gd.is_absolute() else (cand / raw_gd)).resolve()
                    cd_file = gd / "commondir"
                    if cd_file.is_file():
                        raw_cd = Path(cd_file.read_text(encoding="utf-8").strip())
                        cd = (raw_cd if raw_cd.is_absolute() else (gd / raw_cd)).resolve()
                    else:
                        cd = gd
                    return cand, gd, cd
            except OSError:
                return None
    return None


def _fast_read_head_and_ref(git_dir: Path, common_dir: Path) -> tuple[str, str]:
    """Read `(ref_name, head_sha)` directly from `.git/HEAD` without spawning git."""
    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        return "local", ""
    try:
        content = head_file.read_text(encoding="utf-8").strip()
    except OSError:
        return "local", ""
    if content.startswith("ref:"):
        full_ref = content.split(":", 1)[1].strip()
        short_ref = full_ref.removeprefix("refs/heads/")
        head_sha = ""
        loose = common_dir / full_ref
        if loose.is_file():
            try:
                head_sha = loose.read_text(encoding="utf-8").strip()
            except OSError:
                pass
        if not head_sha:
            packed = common_dir / "packed-refs"
            if packed.is_file():
                try:
                    for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.startswith("#") or line.startswith("^"):
                            continue
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == full_ref:
                            head_sha = parts[0]
                            break
                except OSError:
                    pass
        return short_ref, head_sha
    if len(content) >= 12:
        return f"detached:{content[:12]}", content
    return "unborn", ""


def probe_repo(start: Optional[Path] = None) -> RepoInfo:
    """Resolve worktree, git common dir, ref, and HEAD in pure Python (<0.5ms, 0 subprocesses)."""
    p = (Path(start) if start else Path.cwd()).resolve()
    fast = _fast_probe_git_dirs(p)
    if fast is not None:
        wt, gd, common = fast
        ref, head_sha = _fast_read_head_and_ref(gd, common)
        rid = hashlib.sha256(f"omni-memory:repo:v2:{common.as_posix()}".encode("utf-8")).hexdigest()[:24]
        return RepoInfo(is_repo=True, worktree=wt, common_dir=common, repo_id=rid, ref=ref, head=head_sha)
    # Non-git directory
    rid = hashlib.sha256(f"omni-memory:repo:v2:{p.as_posix()}".encode("utf-8")).hexdigest()[:24]
    return RepoInfo(is_repo=False, worktree=p, common_dir=p, repo_id=rid, ref="local", head="")


def fast_context_snapshot(
    info: RepoInfo,
    focus_paths: Iterable[str] = (),
) -> str:
    """Sub-millisecond content-sensitive snapshot for warm `context` reads.

    Combines ref + HEAD + git index stat + direct SHA-256 of focused paths so
    every edit to a focused file changes the token without scanning 10,000
    unrelated files via `git status`.
    """
    h = hashlib.sha256()
    h.update(f"ref:{info.ref}\nhead:{info.head}\n".encode("utf-8"))
    if info.is_repo:
        idx_file = info.worktree / ".git" / "index"
        if not idx_file.is_file():
            fast = _fast_probe_git_dirs(info.worktree)
            if fast is not None:
                idx_file = fast[1] / "index"
        try:
            st = idx_file.stat()
            h.update(f"idx:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        except OSError:
            pass
    for rel in sorted(set(focus_paths)):
        p = info.worktree / rel
        if p.is_file():
            h.update(f"F:{rel}:{file_sha256(p)}\n".encode("utf-8"))
        else:
            h.update(f"D:{rel}\n".encode("utf-8"))
    return h.hexdigest()[:32]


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
        if is_repo(root):
            delta = working_tree_delta(root, known_repo=True)
            paths = sorted(delta.all_touched)
        else:
            # C4-11: Non-git directories have no git status -> incorporate live inventory bytes!
            paths = list_inventory(root)
    else:
        paths = sorted(set(dirty_paths))
    for rel in paths:
        p = root / rel
        if p.is_file():
            h.update(f"M:{rel}:{file_sha256(p)}\n".encode("utf-8"))
        else:
            h.update(f"D:{rel}\n".encode("utf-8"))
    return h.hexdigest()[:32]
