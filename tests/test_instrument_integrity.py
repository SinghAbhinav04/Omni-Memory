"""Bugs where the instrument corrupted, bypassed, or misreported its own measurement.

Six defects found in a 0.10.1 review, each one silently degrading a guarantee rather
than failing loudly. They share a shape worth naming: none of them could be seen from
the outside, because in every case the wrong answer was the *reassuring* one — a green
doctor line, a filter that quarantined nothing, a savings number that only grew.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from omni_memory import cleanup, eviction, inject, savings
from omni_memory.store import Memory, Store


# ── the read-collector probe must not destroy the ledger it is probing ──────

def _only_the_hook(monkeypatch, effect):
    """Replace just the hook subprocess with `effect`, leaving every other call real.

    `_doctor_read_collector` shells out twice: once through `gitmeta._git` to pick the
    probe file, and once to run the hook (the only `shell=True` call). Blanket-patching
    `subprocess.run` breaks the first, so the function finds no probe file and returns
    before touching the ledger at all — a green test that exercised nothing.
    """
    real = subprocess.run

    def _run(*a, **k):
        if not k.get("shell"):
            return real(*a, **k)
        effect()
        return subprocess.CompletedProcess(a, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _run)


def test_doctor_probe_restores_the_agents_own_observation(store, repo, monkeypatch):
    """`doctor` probes the read hook against the first tracked file, clearing that
    file's ledger row first so a pass means the hook actually wrote it. That file is a
    real repo file the agent may have READ this session, and the probe used to delete
    the observation and walk away — after which capture binds the next memory about it
    as `declared` instead of `observed`, silently lowering
    `observation_binding_coverage`. The check certifying the collector was erasing the
    collector's output."""
    from omni_memory import cli

    probe = subprocess.run(["git", "-C", str(repo), "ls-files"],
                           capture_output=True, text=True).stdout.splitlines()[0]
    mine = "a" * 40
    store.read_ledger_put(probe, mine)

    # Stub the HOOK invocation into a no-op that writes nothing — the harsher case,
    # since even a failed probe must put the agent's row back. Only the hook call is
    # replaced (it is the sole `shell=True` one); git must keep working, or the probe
    # finds no file, returns early, and the test passes without exercising anything.
    _only_the_hook(monkeypatch, lambda: None)
    cli._doctor_read_collector(store, repo, lambda *a, **k: None)

    assert store.read_ledger_get(probe) == mine


def test_probe_leaves_no_row_where_there_was_none(store, repo, monkeypatch):
    """The other half of 'restore what you found': when the agent had NOT read the
    probe file, the probe's own write must not be left behind masquerading as an
    observation the agent never made."""
    from omni_memory import cli

    probe = subprocess.run(["git", "-C", str(repo), "ls-files"],
                           capture_output=True, text=True).stdout.splitlines()[0]
    assert store.read_ledger_get(probe) is None

    _only_the_hook(monkeypatch, lambda: store.read_ledger_put(probe, "b" * 40))
    cli._doctor_read_collector(store, repo, lambda *a, **k: None)

    assert store.read_ledger_get(probe) is None


# ── `remember` must be able to anchor ───────────────────────────────────────

def test_remember_anchors_to_files_and_symbols(store, repo, monkeypatch, capsys):
    """`sm.remember` has always accepted files/symbols; the CLI never passed them and
    had no flags for them. So every hand-written memory was unanchored: no blob_shas,
    permanently `not_bindable`, unable to graduate to `verified`, absent from the system
    map, and worth zero savings credit. The one command a human uses was the one that
    could not participate in the provenance story."""
    from omni_memory import cli
    monkeypatch.setattr(cli, "_store", lambda: (store, repo))

    assert cli.main(["remember", "create_order raises ValidationError on empty items",
                     "--kind", "gotcha", "--file", "svc.py",
                     "--symbol", "create_order"]) == 0

    m = store.memories(limit=5)[0]
    assert m["files"] == ["svc.py"] and m["symbols"] == ["create_order"]
    # The anchor is only worth having if it is content-bound — that is what makes the
    # memory re-verifiable later.
    assert m["blob_shas"].get("svc.py")


def test_remember_says_so_when_an_anchor_does_not_resolve(store, repo, monkeypatch, capsys):
    """A path naming nothing reads as provenance and carries none. Still stored (the
    file may be arriving), but never silently."""
    from omni_memory import cli
    monkeypatch.setattr(cli, "_store", lambda: (store, repo))

    cli.main(["remember", "the widget lives in nope.py", "--file", "nope.py"])
    err = capsys.readouterr().err
    assert "can't be content-bound" in err and "nope.py" in err


def test_global_memory_refuses_a_repo_anchor(store, repo, monkeypatch, capsys):
    """A global memory injects into every project, so a path has no repo to resolve
    against. Refusing beats storing an anchor that can never bind."""
    from omni_memory import cli
    monkeypatch.setattr(cli, "_store", lambda: (store, repo))

    assert cli.main(["remember", "I prefer tabs", "--global", "--file", "svc.py"]) == 2
    assert "--global" in capsys.readouterr().err


# ── the noise sweep must actually see the anchors ───────────────────────────

def test_eviction_sweep_decodes_rows_before_filtering(store, repo):
    """`eviction.sweep` built its memory dicts with `dict(row)` instead of
    `_row_to_mem`, so `files` arrived as the JSON *string* `'["zzz.py"]'`. `is_noise`
    then iterated its characters, and a single letter like `p` matches almost any
    English sentence — satisfying the "the anchor is named in the text" waiver. The
    retro-sweep was therefore a no-op for every anchored memory: exactly the bypass the
    0.10.0 filter fix closed, re-entering through a type confusion."""
    junk = ("The overall approach here is generally reasonable and worth "
            "considering further")
    m = store.add_memory(Memory(text=junk, kind="fact", branch="main",
                                files=["zzz.py"], source="heuristic"))

    # What the filter means, given the types it documents:
    assert cleanup.is_noise(junk, ["zzz.py"], [], "heuristic") is True
    # ...and what the sweep must therefore conclude.
    r = eviction.sweep(store, repo, dry_run=True)
    assert any(n["id"] == m.id for n in r["noise"])


# ── savings may only credit reads that could have happened ─────────────────

def test_savings_ignores_anchors_outside_the_repo(repo, tmp_path):
    """`root / rel` resolves `../../elsewhere` happily, and anchors reach the store from
    untrusted input (`omni-memory.json`, teammate shards — handled as ↗external
    everywhere else). Crediting an out-of-tree file bills the agent for a read it could
    never have made, so a crafted snapshot could inflate the headline number without
    bound. This metric's only value is that it is falsifiable."""
    # Exactly one level up — the file must genuinely EXIST at the escaping path, or the
    # test passes because nothing resolved rather than because confinement worked.
    outside = tmp_path.parent / "outside_the_repo.txt"
    outside.write_text("Z" * 40_000)
    escaping = "../" + outside.name
    assert (repo / escaping).is_file()

    base, n = savings.baseline_tokens(repo, [{"files": [escaping]}])
    assert n == 0
    assert base == savings.SEARCH_OVERHEAD      # the search still happened; nothing else


def test_savings_still_credits_real_in_repo_sources(repo):
    """The control: confinement must not cost the measurement its actual subject."""
    base, n = savings.baseline_tokens(repo, [{"files": ["svc.py"]}])
    assert n == 1 and base > savings.SEARCH_OVERHEAD


# ── search must mean what the user typed ───────────────────────────────────

def test_search_does_not_treat_underscore_as_a_wildcard(store):
    """`_` is LIKE's single-character wildcard. In a codebase of snake_case names this
    is not a corner case: `read_ledger` was matching `readXledger`. Parameter binding
    never protected against this — it prevents injection, not pattern semantics."""
    store.add_memory(Memory(text="alpha uses read_ledger for binding", kind="fact",
                            branch="main"))
    store.add_memory(Memory(text="beta uses readXledger elsewhere", kind="fact",
                            branch="main"))

    hits = [m["text"] for m in store.search("read_ledger")["memories"]]
    assert len(hits) == 1 and "read_ledger" in hits[0]


def test_a_bare_percent_is_a_literal_not_everything(store):
    store.add_memory(Memory(text="rollout is at 50% of traffic", kind="fact",
                            branch="main"))
    store.add_memory(Memory(text="nothing to do with rollout", kind="fact",
                            branch="main"))
    assert len(store.search("%")["memories"]) == 1


@pytest.mark.parametrize("raw,expect", [
    ("a_b", r"a\_b"), ("50%", r"50\%"), ("c:\\x", "c:\\\\x"), ("plain", "plain")])
def test_like_escape_covers_every_metacharacter(raw, expect):
    """Backslash included — escaping `_` and `%` with `\\` while leaving a literal
    backslash unescaped just moves the ambiguity."""
    from omni_memory.store import _like_escape      # imported here so the module still
    assert _like_escape(raw) == expect              # collects against an unfixed store


# ── the legend must describe the markers that are actually present ─────────

#: Distinct subjects on purpose — `build_block` suppresses near-duplicates, so
#: near-identical filler would collapse to one line and never exercise a mixed block.
_SUBJECTS = ["Orders are validated before insert in svc.py",
             "Kafka publishes order.created after the row is written",
             "Retries use exponential backoff capped at thirty seconds"]


def _block_with(store, repo, evidences):
    for subject, ev in zip(_SUBJECTS, evidences):
        store.add_memory(Memory(text=subject, kind="decision", branch="main",
                                files=["svc.py"], evidence=ev))
    return inject.build_block(store, repo)


def test_verified_only_block_explains_the_check(store, repo):
    """Both evidence markers were gated on `has_inferred`, so a block of only ✓
    memories printed no legend at all — an unexplained marker on precisely the memories
    the agent is most meant to trust."""
    block = _block_with(store, repo, ["verified"])
    assert " ✓" in block
    assert "✓=verified" in block
    assert "~=inferred" not in block          # not present, so not paid for


def test_inferred_only_block_does_not_define_an_absent_marker(store, repo):
    """The other direction: spending tokens defining ✓ in a block that has none. The
    whole point of collapsing three Note: paragraphs into one line was to stop paying
    for text about markers that are not there."""
    block = _block_with(store, repo, ["inferred"])
    assert " ~" in block and "~=inferred" in block
    assert "✓=verified" not in block


def test_mixed_block_explains_both(store, repo):
    block = _block_with(store, repo, ["verified", "inferred"])
    assert "✓=verified" in block and "~=inferred" in block


def test_stated_only_block_has_no_evidence_legend(store, repo):
    """`stated` carries no marker, so there is nothing to explain."""
    block = _block_with(store, repo, ["stated"])
    assert "✓=verified" not in block and "~=inferred" not in block


# ── one graph, one number ──────────────────────────────────────────────────

def test_build_and_doctor_agree_on_what_a_symbol_is(store, repo):
    """`build` printed `len(nodes)` — every row, per-file nodes included — under the
    label "symbols", while `doctor` counted only functions/methods/classes. Same graph,
    two sizes, and `build`'s own "N symbols (M files)" double-counted the M."""
    from omni_memory.graph import build as codegraph
    cg = codegraph.build_code_graph(store, repo)

    nodes, _ = store.code_graph()
    doctor_count = sum(1 for n in nodes if n["kind"] in ("function", "method", "class"))
    assert cg["symbols"] == doctor_count
    assert cg["nodes"] > cg["symbols"]        # the file nodes are the difference
