"""Inject + enforce — build the VERIFIED PROJECT MEMORY block for a prompt.

This is what makes the agent *use* memory instead of hallucinating: relevant
memories (scoped to the current branch + base) are injected with hard rules to
cite what was used and to admit when something isn't in memory.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from . import branch as branchmod, gitmeta
from .store import Store, _similar

_PATH_RE = re.compile(r"[\w./-]+\.[A-Za-z0-9]{1,5}")


def _files_in_play(root: Path, query: str, files: Optional[list[str]]) -> list[str]:
    """What the agent is working on: explicit files + file paths named in the
    prompt + files with uncommitted changes. Drives graph-proximity ranking."""
    fip = set(files or [])
    # Resolve candidates against the working tree instead of trusting the regex.
    # `[\w./-]+\.[A-Za-z0-9]{1,5}` plus an `"." in m` test admits `3.11`, `0.9`,
    # `node.js` and `e.g` — which then fed rank(files=…) and proximity as if they
    # were real anchors. session_memory._FILE_RE was tightened for exactly this;
    # inject was doing neither check.
    for m in _PATH_RE.findall(query or ""):
        if ("/" in m or "." in m) and (root / m).exists():
            fip.add(m)
    changed = gitmeta._git(root, "diff", "--name-only", "HEAD")
    fip.update(ln.strip() for ln in changed.splitlines() if ln.strip())
    return [f for f in fip if f]

# Terse by design: this block is the session-start seed and the on-demand pull
# (`omni-memory inject`), so it stays high-signal without a per-prompt token cost.
ENFORCE_RULES = (
    "Rules: trust these; cite [id]s used; not here or in the code → say "
    "\"not in memory\"; re-verify ⚠STALE."
)


# Keep the per-prompt injection cheap: it rides on EVERY message, so it must be
# a tight, high-signal budget rather than a memory dump. Defaults are overridable
# per-project via meta keys so users can trade recall for tokens.
_MAX_ITEMS = 8           # hard cap on injected memories (was 10)
_WIDEN_ITEMS = 4         # when nothing matched, only a few top memories
_TEXT_CAP = 200          # truncate long memory text (at a word boundary)
_CHAR_BUDGET = 1400      # ~350 tokens for the whole block (was 1800)
# Relative relevance floor. BM25 keeps anything scoring above zero, so a query whose
# best hit scores 12 would still drag in a 0.9 that matched one generic word. Those
# tail items cost the same tokens as the real answer and dilute it. Keep a memory
# only if it scores >= this fraction of the best hit, or is anchored to the files /
# symbols in play (proximity is its own evidence of relevance).
_MIN_RELEVANCE = 0.30
# What to inject when the request matched NOTHING in memory:
#   protected — only locked/constitutional memories (standing rules, architecture)
#   recent    — the few most recent memories (the old behaviour)
#   none      — nothing; the agent reads the code
_ON_MISS = "protected"


def _relevant(mems: list[dict], floor: float) -> list[dict]:
    """Drop the weak tail of a ranked list (see _MIN_RELEVANCE). Order preserved."""
    if not mems or floor <= 0:
        return mems
    top = max((m.get("_score") or 0.0) for m in mems)
    if top <= 0:
        return mems
    return [m for m in mems
            if m.get("_anchored") or m.get("protected")
            or (m.get("_score") or 0.0) >= floor * top]


def _clip(text: str, cap: int) -> str:
    """Trim to `cap` chars at a word boundary — never mid-word — with an ellipsis.
    (The store keeps the full memory; this only shrinks it for the prompt.)"""
    if len(text) <= cap:
        return text
    cut = text[:cap - 1]
    sp = cut.rfind(" ")
    if sp > cap * 0.6:                        # prefer a clean word break
        cut = cut[:sp]
    return cut.rstrip(" ,;:.-") + "…"


def build_block(store: Store, root: Path, query: str = "",
                files: Optional[list[str]] = None, limit: int = _MAX_ITEMS,
                event: str = "") -> str:
    """Build the `VERIFIED PROJECT MEMORY` block injected into a prompt.

    Scopes to the current branch+base, ranks memories by relevance to the query
    and the files in play, then emits a *budget-capped* set with enforcement
    rules. Returns "" when there's nothing worth injecting. Kept deliberately
    lean because it rides on every message (see the _MAX_* / _CHAR_BUDGET caps).

    `event` names the pull for the savings ledger ("session" | "prompt" | "pull") and
    is recorded only when passed. Callers that build a block merely to MEASURE it —
    `gain`'s own footprint report — pass nothing, so the metric can never count itself.
    """
    # per-project overrides (set via `omni-memory gain --max-items/--budget`)
    limit = int(store.get_meta("inject_max_items", limit))
    char_budget = int(store.get_meta("inject_char_budget", _CHAR_BUDGET))
    widen = int(store.get_meta("inject_widen_items", _WIDEN_ITEMS))
    cur, base = branchmod.scope(store, root)
    branch = None if cur == "*" else cur
    fip = _files_in_play(root, query, files)
    from .graph import proximity
    context = proximity.context_from_files(store, fip)
    mems = store.memories(branch=branch, base=base, files=fip or None,
                          query=query, context=context, limit=limit)
    if query:
        mems = _relevant(mems, float(store.get_meta("inject_min_relevance",
                                                    _MIN_RELEVANCE)))
    widened = False
    if not mems and query:  # nothing matched the request
        widened = True
        on_miss = store.get_meta("inject_on_miss", _ON_MISS)
        if on_miss == "recent":   # a FEW top memories, never a 20-item dump
            mems = store.memories(branch=branch, base=base, limit=widen)
        elif on_miss == "protected":  # only the standing rules: unrelated facts are noise
            mems = [m for m in store.memories(branch=branch, base=base, limit=200)
                    if m.get("protected")][:widen]
        else:
            mems = []
    # layer in a few cross-project (global) memories from ~/.omni-memory so the
    # user's standing knowledge/preferences travel into every project. Only if a
    # global store already exists — don't materialize one just by injecting.
    gitems = int(store.get_meta("inject_global_items", 3))
    from .store import global_dir
    if gitems > 0 and (global_dir() / "omni.db").exists():
        try:
            from .store import Store as _Store
            gs = _Store(exact_dir=global_dir())
            seen = {m["id"] for m in mems}
            for gm in gs.memories(query=query, limit=gitems):
                if gm["id"] not in seen:
                    gm["_global"] = True
                    mems.append(gm)
        except Exception:  # noqa: BLE001
            pass
    if not mems:
        return ""
    # chain-complete: a decision and its gotcha/constraint on the same symbol must
    # travel together — a partial causal chain is close to useless. Pull co-anchored
    # siblings for the top picks (bounded) so ranking can't fragment a chain.
    if store.get_meta("chain_complete", True):
        seen = {m["id"] for m in mems}
        chained = []
        for m in mems[:5]:
            for sib in store.linked_memories(m, seen, limit=2):
                seen.add(sib["id"])
                sib["_chain"] = True
                chained.append(sib)
        mems = mems + chained
    scope_label = "all branches" if cur == "*" else (
        f"branch '{cur}'" + (f" + base '{base}'" if base else ""))
    lines = [
        "=== VERIFIED PROJECT MEMORY (OmniMemory) ===",
        f"scope: {scope_label}" + (
            (" · top general memories" if store.get_meta("inject_on_miss", _ON_MISS) == "recent"
             else " · nothing matched this request; standing rules only")
            if widened else ""),
        ENFORCE_RULES,
        "",
    ]
    conflicted = store.conflict_member_ids()      # ids in an unresolved merge conflict
    used, budget = 0, char_budget
    has_external = has_inferred = has_verified = has_conflict = False
    emitted: list[dict] = []                      # what actually made it into the block
    emitted_texts: list[str] = []
    for m in mems:
        # Near-duplicates cost the budget twice for one fact. The store already knows
        # how to tell them apart (`_supersede_duplicates` uses the same comparison), so
        # reuse it rather than inventing a second notion of "the same memory".
        if any(_similar(m["text"], prev) for prev in emitted_texts):
            continue
        tag = f"[{m['id']}]"
        where = (" · " + ", ".join(m["files"][:2])) if m["files"] else ""
        # provenance: global / externally-sourced (imported or a committed shared
        # file) memories are NOT this project's own capture — mark them so the
        # agent weights them accordingly instead of trusting them as ground truth.
        if m.get("_global"):
            br = " 🌐global"
            has_external = True
        elif m.get("source") in ("shared", "imported"):
            br = " ↗external"
            has_external = True
        else:
            br = "" if cur != "*" else f" ({m['branch']})"
        stale = " ⚠STALE" if m.get("stale") else ""
        lock = " 🔒" if m.get("protected") else ""
        conflict = ""
        if m["id"] in conflicted:                 # contradicts another memory post-merge
            conflict = " ⚠CONFLICT"
            has_conflict = True
        # evidence: how it was learned. ✓ = confirmed by outcome (trust it);
        # ~ = inferred/unconfirmed (weigh lightly). stated → no marker.
        ev = {"verified": " ✓", "inferred": " ~"}.get(m.get("evidence"), "")
        if m.get("evidence") == "inferred":
            has_inferred = True
        elif m.get("evidence") == "verified":
            has_verified = True
        chain = "↳ " if m.get("_chain") else ""   # a linked chain member of a pick above
        text = _clip(m["text"], _TEXT_CAP)
        line = f"{chain}{tag}{ev}{lock} {m['kind']}{br}{stale}{conflict}: {text}{where}"
        if used and budget - len(line) < 0:   # keep at least one; then honor budget
            break
        lines.append(line)
        emitted.append(m)
        emitted_texts.append(m["text"])
        budget -= len(line)
        used += 1
    # One legend line naming only the markers that actually appear, instead of up to
    # three ~90-token Note: paragraphs. The markers are already in the block; the agent
    # needs their meaning, not a paragraph arguing for it.
    #
    # Each marker is gated on ITS OWN flag. Keying both evidence markers off
    # `has_inferred` got this wrong in both directions: a block of only ✓ memories
    # printed no legend at all (an unexplained marker on the memories the agent is most
    # meant to trust), and a block of only ~ memories spent tokens defining a ✓ that was
    # not there.
    legend = []
    if has_verified and has_inferred:
        legend.append("✓=verified by outcome, trust it · ~=inferred, re-verify first")
    elif has_verified:
        legend.append("✓=verified by outcome, trust it")
    elif has_inferred:
        legend.append("~=inferred, re-verify first")
    if has_external:
        legend.append("↗external/🌐global came from outside this project's capture — "
                      "verify before trusting")
    if has_conflict:
        legend.append("⚠CONFLICT contradicts another memory post-merge — re-verify, "
                      "then `omni-memory resolve <id>`")
    if legend:
        lines.insert(3, "Key: " + " · ".join(legend))
    lines[1] = lines[1].replace("scope:", f"scope: {used} item(s) ·", 1)
    # The closer only has to CLOSE. "cite [id]s used" is already in the Rules
    # line above; saying it twice costs the budget on every single pull.
    lines.append("=== END MEMORY ===")
    block = "\n".join(lines)
    # Both bookkeeping calls below take `emitted` — what actually reached the block.
    # NOT `mems[:used]`: that stopped matching once near-duplicates began being skipped
    # mid-loop, which would pin and bill memories the agent was never shown.
    #
    # VERIFY -> USE: this pull is a verification, so pin what each memory is being
    # trusted on as it stands right now. Citing an [id] later re-checks these pins, which
    # is what lets a memory that goes stale MID-TASK be caught — `⚠STALE` above is
    # refresh-time and cannot see that window.
    try:
        from . import witness
        witness.pin(store, root, emitted)
    except Exception:  # noqa: BLE001 — injection must never fail on a bookkeeping error
        pass
    if event:
        from . import savings
        savings.record(store, root, block, emitted, event, branch=cur)
    return block
