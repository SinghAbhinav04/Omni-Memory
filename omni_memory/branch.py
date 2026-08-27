"""Branch-aware memory: sync git topology into the store, resolve scope."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from . import gitmeta
from .store import Store


def sync_git(store: Store, root: Path) -> dict:
    """Pull the current git topology into the store. Returns the snapshot."""
    snap = gitmeta.snapshot(root)
    for b in snap["branches"]:
        store.upsert_branch(**b)
    for c in snap["commits"]:
        store.upsert_commit(c["sha"], c["branch"], c["author"], c["date"],
                            c["message"], c["files"])
    store.set_meta("default_branch", snap["default"])
    classify_branches(store, root)
    from . import staleness
    staleness.recompute(store, root)
    return snap


def full_refresh(store: Store, root: Path) -> dict:
    """Everything the dashboard shows, rebuilt from the current repo state:
    the code graph, git topology, branch classification, and symbol-level
    staleness. This is what the auto-refresh watcher runs so the user never has
    to invoke `map`/`check`/`branches` by hand."""
    try:
        from .graph import build as codegraph
        codegraph.build_code_graph(store, root)
    except Exception:  # noqa: BLE001 — fall back to file-level staleness
        pass
    snap = sync_git(store, root)
    ok = True
    try:  # flag orphans (deleted source) + earn `verified` for re-fetchable, cited memory
        from . import staleness
        staleness.reconcile(store, root)
        staleness.graduate_verified(store, root)
    except Exception:  # noqa: BLE001
        # reconcile writes set_stale() without committing and commits once at the
        # end. Swallowing the error left those UPDATEs pending on the connection,
        # and set_meta below would then COMMIT a half-applied pass — under a
        # signature claiming success, so refresh_if_stale never retried.
        ok = False
        try:
            store.db.rollback()
        except Exception:  # noqa: BLE001
            pass
    try:  # keep the IDE-agnostic AGENTS.md context current for the next session
        from . import agentsmd
        agentsmd.write(store, root)
    except Exception:  # noqa: BLE001
        ok = False
    if ok:  # remember the state we just built at, so refresh_if_stale can skip
        try:
            store.set_meta("last_refresh_sig", _refresh_signature(store, root))
        except Exception:  # noqa: BLE001
            pass
    return snap


def _refresh_signature(store: Store, root: Path) -> str:
    """Fingerprint of the state we last built at.

    Outside a repo `gitmeta.state_signature` returns "", and refresh_if_stale read
    that falsy value as "always stale" — so every `inject` in a project with
    `.omni-memory/` but no `.git` (find_project_root accepts either) re-parsed the
    entire repo. Fall back to something that still moves when the tree does."""
    sig = gitmeta.state_signature(root)
    if sig:
        return sig
    try:
        from .graph import extract
        files = extract._source_files(root)
        newest = max((f.stat().st_mtime for f in files), default=0.0)
        return f"nogit:{len(files)}:{newest:.0f}"
    except Exception:  # noqa: BLE001
        return "nogit:unknown"


def refresh_if_stale(store: Store, root: Path) -> bool:
    """Rebuild only when git state changed since the last refresh. The code graph
    is already persisted in SQLite, so re-parsing the whole repo on every fresh
    process (e.g. a SessionStart hook) is wasted work when nothing moved. Returns
    True if it rebuilt."""
    sig = _refresh_signature(store, root)
    if sig and sig == store.get_meta("last_refresh_sig") and store.has_code_graph():
        return False
    full_refresh(store, root)
    return True


def classify_branches(store: Store, root: Path, dry_run: bool = False) -> list[tuple]:
    """Keep branch statuses honest so eviction can act on them:

      merged     -> re-anchor its memories onto the base (they're base truth now)
      abandoned  -> was recorded, now gone from git refs, never merged (deleted)
      dormant    -> still exists but quiet > dormancy_days AND base moved ahead
      active     -> otherwise

    Returns the (name, new_status) transitions this pass. With `dry_run` the
    transitions are computed and returned but nothing is written — this is called
    from eviction.sweep, whose --dry-run is documented as a preview and must not
    reanchor memories or supersede duplicates as a side effect.
    """
    if not gitmeta.is_repo(root):
        return []
    live = set(gitmeta.list_branches(root, include_remotes=True))
    base = store.get_meta("default_branch") or gitmeta.default_branch(root)
    cur = gitmeta.current_branch(root)
    now = time.time()
    dormancy = float(store.get_meta("dormancy_days", 60)) * 86400
    # Consider every branch we've recorded AND every branch a memory is tagged to
    # (so a memory on a deleted branch we never synced still gets caught).
    recorded = {b["name"]: b["status"] for b in store.branches()}
    tagged = {r["branch"] for r in store.db.execute(
        "SELECT DISTINCT branch FROM memory")}
    changed: list[tuple] = []
    for name in recorded.keys() | tagged:
        if not name or name == base:
            continue
        st = recorded.get(name, "active")
        if st == "merged":
            if dry_run:
                continue
            rec = store.reanchor_branch(name, base)  # idempotent; reconciles on move
            if rec.get("deduped") or rec.get("conflicts"):
                store.add_event(base, f"merged {name}: {rec['deduped']} duplicate(s) collapsed"
                                + (f", ⚠ {rec['conflicts']} conflict(s) to resolve"
                                   if rec['conflicts'] else ""))
            continue
        if name not in live:
            # Gone from refs — but "deleted" is not the same as "abandoned". The
            # normal PR flow squash-merges and then deletes the branch, so by the
            # time we look it was never recorded `merged`. Ask git whether the work
            # actually landed, using the commit anchors on the branch's own
            # memories; guessing "abandoned" quarantined shipped work.
            new = "merged" if _landed(store, root, name, base) else "abandoned"
        else:
            _, behind = gitmeta.ahead_behind(root, name, base)
            age = now - gitmeta.tip_time(root, name)
            if name != cur and age > dormancy and behind > 0:
                new = "dormant"
            else:
                new = "active"
        if new != st:
            if not dry_run:
                if name in recorded:
                    store.update_branch_status(name, new)
                else:                            # branch we only knew via a memory
                    store.upsert_branch(name=name, status=new)
            changed.append((name, new))
    return changed


def _landed(store: Store, root: Path, name: str, base: str) -> bool:
    """Did a now-deleted branch's work reach `base`? True if any commit anchor on
    its memories is an ancestor of base (squash/rebase merges leave no merge
    commit and no ref, so this is the only trace left)."""
    rows = store.db.execute(
        "SELECT DISTINCT commit_range FROM memory "
        "WHERE branch=? AND COALESCE(commit_range,'')!=''", (name,)).fetchall()
    for r in rows:
        # commit_range is stored as a short sha, or `a..b` for a range
        sha = str(r["commit_range"]).split("..")[-1].strip()
        if gitmeta.landed_in(root, sha, base):
            return True
    return False


def on_branch_change(store: Store, root: Path) -> None:
    """Re-sync topology (now also classifies + re-anchors merged branches)."""
    sync_git(store, root)


def scope(store: Store, root: Path) -> tuple[str, Optional[str]]:
    """(current_branch, base_branch|None) honoring the branch-aware toggle.

    branch-aware ON  → memory for current branch + its base.
    branch-aware OFF → all branches (base returned as None, current as '*').
    """
    if not store.get_meta("branch_aware", True):
        return "*", None
    cur = gitmeta.current_branch(root)
    base = store.get_meta("default_branch") or gitmeta.default_branch(root)
    return cur, (base if base != cur else None)


