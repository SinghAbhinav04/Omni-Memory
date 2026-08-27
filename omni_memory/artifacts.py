"""AI-written doc artifacts — api-map.md and linkup.md.

Modeled on the hand-written work/docs kb: an endpoint→service→repo API map and a
master cross-reference (Mermaid dependency graph + controller/service/repo maps +
Kafka contracts + shared DBs/code). These regenerate from the live codebase so
they never drift.
"""
from __future__ import annotations

from pathlib import Path

from . import context, llm
from .store import Store

APIMAP_PROMPT = """\
You are OmniMemory generating `api-map.md` for this repository. Output ONLY
GitHub-flavored Markdown (no preamble). Structure:
- A short header: base path / auth headers if evident.
- One section per controller/route group, each with a table:
  | Method | Path | Request (DTO/params) | Flow: Controller -> Service -> Repository/downstream |
Be specific: real controller/service/repo class names, real paths, real DTOs,
real downstreams (DB, Kafka topic, external API). Note Kafka publishes as
`-> Kafka <topic>`. If a detail is inferred, append `(inferred)`. Base it strictly
on the code below — do not invent endpoints.
"""

LINKUP_PROMPT = """\
You are OmniMemory generating `linkup.md`, the master cross-reference. Output ONLY
Markdown. Include, in order:
1. `## Dependency graph` — a Mermaid ```mermaid graph LR``` of repos/services/DBs/
   queues and how they call each other (REST, Kafka topics, shared DB).
2. `## Controller -> Service -> Repository` — a table of the main call chains.
3. `## Event contracts` — Kafka topics with producer(s) and consumer(s).
4. `## Shared data & code` — shared DBs/collections and shared utility classes.
Use real names from the code below. Mark inferred items `(inferred)`. No preamble.
"""


def _generate(root: Path, prompt: str) -> str:
    ctx = context.gather(root)
    return llm.complete(prompt, ctx).strip()


#: A useful artifact is a document. Anything shorter is a refusal, a rate-limit
#: notice, or an empty completion — llm.complete's agent path returns r.stdout
#: whenever the CLI exits 0, so all three arrive as "success".
_MIN_ARTIFACT_CHARS = 40


def _write_artifact(store: Store, name: str, prompt: str, root: Path) -> Path:
    out = store.dir / name
    text = _generate(root, prompt)
    if len(text) < _MIN_ARTIFACT_CHARS:
        # Never let a bad generation destroy a good artifact: this used to
        # write_text() unconditionally, so one empty response replaced a working
        # api-map.md with a single newline.
        raise RuntimeError(
            f"model returned {len(text)} chars for {name} — keeping the existing "
            "file rather than overwriting it")
    from .store import atomic_write        # atomic: two runs can race on this path
    atomic_write(out, text + "\n")
    return out


def generate_apimap(store: Store, root: Path) -> Path:
    return _write_artifact(store, "api-map.md", APIMAP_PROMPT, root)


def generate_linkup(store: Store, root: Path) -> Path:
    return _write_artifact(store, "linkup.md", LINKUP_PROMPT, root)


def generate_all(store: Store, root: Path) -> list[Path]:
    return [generate_apimap(store, root), generate_linkup(store, root)]
