"""The injected block was 87% junk, and compressing junk is not an optimisation.

Measured on this repo's own store at v0.10.2: 361 tokens injected every session, of
which 305 were item payload and roughly 265 of that was transcript fragments. Every one
of those fragments passed `_has_anchor`, because technical chatter is full of backticks,
CamelCase and ALLCAPS — "does this text contain a code-ish token" is nearly free to
satisfy. So the strict path was strict about the wrong property.

These rules ask a different question, one that does not depend on vocabulary: is this a
complete claim, or a piece of one? They apply to EVERY source, because a half-sentence is
not a fact regardless of which extractor produced it.
"""
from __future__ import annotations

import json

import pytest

from omni_memory import cleanup, inject, savings
from omni_memory.store import Memory, Store


# ── fragments ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text", [
    # Real examples pulled from this repo's store, each one previously injected.
    "That keeps all the force (blob-SHA vs writer-id, the exact drift/delete detection)",
    "Record, don't silently coexist.** A lightweight `conflicts(id_a, id_b)` table",
    'survives compaction" should be in the docs for whatever Anthropic ships natively',
    "`hook` renders `==SUPPRESS==` on Python 3.9 — the correct way to hide is:",
    "Cool teal/green nodes** = well-remembered + fresh + verified",
    "It returns the same answer for a complete install and a broken one",
    "This is why the check cannot live inside the thing it checks",
])
def test_sentence_fragments_are_not_facts(text):
    """A trailing colon, an unbalanced `**`/backtick/quote, or a pronoun with no
    referent in the memory itself — each means the stored text is a slice of something
    longer, and a slice cannot be read on its own six weeks later."""
    assert cleanup.is_noise(text, [], [], "session") is True


@pytest.mark.parametrize("text", [
    "never call payments.charge() before the order row is committed",
    "POST /orders -> validate -> insert orders table -> publish order.created to Kafka",
    "Auth uses JWT in an access_token cookie, refresh in an httpOnly cookie",
    "This module owns order creation and nothing else",          # concrete subject
    "Here the limiter fails open, which load tests must account for",
    "The retry budget is 3 attempts with exponential backoff",
    'The header must be exactly "application/json" or the gateway 415s',  # balanced
])
def test_whole_claims_survive(text):
    """The control, and the one that matters: a rule that also eats real facts is worse
    than the junk it removes. `This`/`Here` are kept when a concrete subject follows —
    only a bare copula ("This is why…") has nothing to point at."""
    assert cleanup.is_noise(text, [], [], "session") is False


def test_a_quoted_term_is_not_a_sliced_quote():
    """`"` is only evidence of slicing when the count is ODD. A memory quoting one term
    has two, and apostrophes are never counted at all — they make contractions, not
    pairs, so "don't" must not read as an unbalanced quote."""
    assert cleanup._is_fragment('the mode is "auto" by default') is False
    assert cleanup._is_fragment("don't call charge() before commit") is False
    assert cleanup._is_fragment('starts inside someone" quote') is True


# ── metrics dumps ──────────────────────────────────────────────────────────

def test_a_terminal_metrics_line_is_not_a_fact():
    """`fold 8 · lost 0 · collides_at 0 · headroom 8 · thr(perp) 10 · thr(hex) 9,292`
    was being stored as a `flow` and injected every session. Keyed on the SHAPE — three
    or more `·`-separated segments, most carrying a number — not on any tool's format."""
    dump = ("fold  8 · lost 0 · collides_at 0 · headroom 8 · thr(perp) 10 · "
            "thr(hex) 9,292 → NOT_YET_MEASURABLE")
    assert cleanup._is_metrics_dump(dump) is True
    assert cleanup.is_noise(dump, [], [], "session") is True


def test_a_prose_fact_using_separators_is_kept():
    """The control: separators are a formatting choice, not a tell. Without digits in
    most segments this is a pipeline description, which is exactly a `flow` memory."""
    assert cleanup._is_metrics_dump("POST /orders · validate · insert · publish") is False


def test_two_segments_are_never_a_dump():
    """A dump needs a run of them. `serve.py · the /api/healthmap endpoint` is an
    ordinary anchored memory rendered with its file."""
    assert cleanup._is_metrics_dump("port 8080 · timeout 30") is False


# ── the rules apply to every source, not just the noisy ones ───────────────

def test_fragments_are_rejected_even_from_a_trusted_source():
    """`source not in _STRICT_SOURCES` returns early, so anchor-based rules never see
    AI or manual prose. That exemption is right for the ANCHOR rule (an LLM writing
    prose about a decision is the intended case) and wrong for these: an extractor that
    hands back half a sentence has made the same mistake the transcript scanner makes,
    and trusting the source is not a reason to store something unreadable."""
    frag = "That keeps all the force of the original design"
    for source in ("manual", "session", "ai-build", "heuristic", "doc"):
        assert cleanup.is_noise(frag, [], [], source) is True, source


# ── bogus anchors: git decides what was ever a path ────────────────────────

def test_invented_anchors_are_pruned_but_deleted_files_are_kept(store, repo):
    """0.10.0 stopped MINTING anchors like `0.01` and `3.9` from version numbers;
    memory captured before it kept them, and they render in every injected line, draw
    phantom buildings, and help junk satisfy the "names its anchor" waiver.

    The distinction is NOT "does this resolve today" — a deleted source file also fails
    that, and `reconcile` depends on it to report ORPHANED. So git is the authority: an
    anchor is dropped only when git has never heard of it."""
    import subprocess
    gone = repo / "deleted_later.py"
    gone.write_text("x = 1\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "add"], capture_output=True)
    gone.unlink()
    subprocess.run(["git", "-C", str(repo), "commit", "-qam", "rm"], capture_output=True)

    m = store.add_memory(Memory(
        text="shipped on 3.9 and 3.11, see deleted_later.py and svc.py",
        kind="fact", branch="main",
        files=["3.9", "3.11", "0.01", "e.g", "deleted_later.py", "svc.py"]))

    pruned = store._prune_bogus_anchors()
    kept = store.get_memory(m.id)["files"]

    assert pruned == 4                                  # the four that never existed
    assert set(kept) == {"deleted_later.py", "svc.py"}  # orphan signal preserved


def test_pruning_is_a_no_op_on_a_clean_store(store, repo):
    """It costs one `git log` per DISTINCT non-resolving path, and a healthy store has
    none — so the common case must not spawn a single subprocess."""
    store.add_memory(Memory(text="svc.py owns order creation", kind="fact",
                            branch="main", files=["svc.py"]))
    assert store._prune_bogus_anchors() == 0


# ── the point of all of it ─────────────────────────────────────────────────

def test_junk_no_longer_reaches_the_budget(store, repo):
    """End to end: the block's char budget is finite, so every fragment admitted is a
    real memory denied. With eight junk candidates and two facts competing, the facts
    must be what gets served."""
    junk = [
        "That keeps all the force of the exact drift and delete detection",
        "fold 8 · lost 0 · collides_at 0 · headroom 8 · thr(perp) 10 · thr(hex) 9,292",
        "Record, don't silently coexist.** A lightweight conflicts table",
        'survives compaction" should be in the docs for whatever ships natively',
        "This is why the collector cannot be checked from its own output",
    ]
    facts = [
        "never call payments.charge() before the order row is committed",
        "Auth uses JWT in an access_token cookie, refresh in an httpOnly cookie",
    ]
    for t in junk + facts:
        if not cleanup.is_noise(t, [], [], "session"):
            store.add_memory(Memory(text=t, kind="fact", branch="main"))

    block = inject.build_block(store, repo)
    for t in facts:
        assert t[:30] in block
    for t in junk:
        assert t[:30] not in block


def test_the_closer_does_not_repeat_the_rules_line(store, repo):
    """`=== END MEMORY — cite [id]s you used ===` restated an instruction the Rules line
    already carries, on every pull. The closer only has to close."""
    store.add_memory(Memory(text="Auth uses JWT in an access_token cookie",
                            kind="decision", branch="main"))
    block = inject.build_block(store, repo)
    assert block.rstrip().endswith("=== END MEMORY ===")
    assert block.count("cite [id]s") == 1        # in Rules, and only there
