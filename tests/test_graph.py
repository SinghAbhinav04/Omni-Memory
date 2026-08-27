"""Code graph: extraction fields, incremental cache, build resolution, dossier,
and symbol-level staleness."""
from pathlib import Path

from omni_memory.graph import extract, build as codegraph


def _sym(fx, name):
    return next(s for s in fx["symbols"] if s["name"] == name)


def test_extract_fields(repo):
    fx = extract.extract_file(repo / "svc.py", repo)
    co = _sym(fx, "create_order")
    assert co["kind"] == "method"
    assert co["signature"].startswith("(self, user, items)")
    assert "order" in co["doc"].lower()
    assert "ValidationError" in co["raises"]


def test_is_emit():
    assert extract.is_emit("publish") and extract.is_emit("emitEvent")
    assert not extract.is_emit("insert")


def test_incremental_cache_reparses_only_changed(repo):
    r1 = extract.extract_repo(repo)
    assert r1["reparsed"] == r1["files_parsed"] >= 1
    r2 = extract.extract_repo(repo)
    assert r2["reparsed"] == 0                      # nothing changed
    (repo / "svc.py").write_text((repo / "svc.py").read_text() + "\ndef added():\n    return 0\n")
    r3 = extract.extract_repo(repo)
    assert r3["reparsed"] == 1                      # exactly the touched file


def test_build_resolves_calls_and_inheritance(store, repo):
    summary = codegraph.build_code_graph(store, repo)
    assert summary["nodes"] > 0
    nodes, edges = store.code_graph()
    by_id = {n["id"]: n for n in nodes}
    # create_order → _insert / _publish resolved as calls
    calls = {(e["src"], e["dst"]) for e in edges if e["rel"] == "calls"}
    co = next(n["id"] for n in nodes if n["name"] == "create_order")
    ins = next(n["id"] for n in nodes if n["name"] == "_insert")
    assert (co, ins) in calls
    # Service inherits Base
    inh = {(e["src"], e["dst"]) for e in edges if e["rel"] == "inherits"}
    svc = next(n["id"] for n in nodes if n["name"] == "Service")
    base = next(n["id"] for n in nodes if n["name"] == "Base")
    assert (svc, base) in inh
    assert by_id  # sanity


def test_empty_extract_keeps_previous_graph(store, repo):
    codegraph.build_code_graph(store, repo)
    assert store.has_code_graph()
    n = len(store.code_graph()[0])
    (repo / "svc.py").unlink()                     # nothing parseable left
    extract._EXTRACT_CACHE.clear()
    r = codegraph.build_code_graph(store, repo)
    assert r.get("kept_previous")                  # did NOT wipe
    assert len(store.code_graph()[0]) == n         # previous graph intact


def test_build_command_builds_code_graph(repo, monkeypatch):
    import types
    import omni_memory.cli as cli
    monkeypatch.chdir(repo)
    # `no_docs_gen` arrived in 0.10.0 when the separate `artifact` command was folded
    # into `build`; the AI-doc pass is skipped here along with the AI pass itself.
    cli.cmd_build(types.SimpleNamespace(no_ai=True, no_docs=True, no_docs_gen=True))
    from omni_memory.store import Store
    assert len(Store(repo).code_graph()[0]) > 0    # first build populates it


def test_only_project_source_graphed(tmp_path):
    """Build output, dependencies, and minified bundles must be excluded — only
    the developer's own (git-tracked, non-ignored) source is graphed."""
    import subprocess
    d = tmp_path / "proj"
    d.mkdir()
    subprocess.run(["git", "-C", str(d), "init", "-q"], check=True)
    (d / "app.py").write_text("def handler():\n    return svc()\ndef svc():\n    return 1\n")
    (d / ".gitignore").write_text(".omni-memory/\n.next/\nnode_modules/\n")
    (d / ".next").mkdir(); (d / ".next" / "chunk.js").write_text("function asyncModule(){}\n")
    (d / "node_modules").mkdir(); (d / "node_modules" / "l.js").write_text("function vendored(){}\n")
    (d / "b.min.js").write_text("function a(){}" * 500 + "\n")
    subprocess.run(["git", "-C", str(d), "add", "app.py", ".gitignore", "b.min.js"],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(d), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "i"], check=True, capture_output=True)
    extract._EXTRACT_CACHE.clear()
    fx = extract.extract_repo(d)
    names = {s["name"] for s in fx["symbols"] if s["kind"] in ("function", "method", "class")}
    assert {"handler", "svc"} <= names             # real source in
    assert "asyncModule" not in names              # .next build output out
    assert "vendored" not in names                 # node_modules out
    assert "a" not in names                         # minified bundle out


def test_js_regex_extraction():
    """The stdlib JS/TS backend (no tree-sitter) graphs functions, classes,
    methods, calls, and throws — so the plugin works on a TypeScript repo."""
    ts = (
        "export async function createClaim(user, amount) {\n"
        "  if (!amount) throw new ValidationError('no amount');\n"
        "  return insertClaim(user, amount);\n"
        "}\n"
        "function insertClaim(u, a) { return {id: 1}; }\n"
        "class ClaimService extends BaseService {\n"
        "  async process(id) {\n"
        "    return createClaim('x', 1);\n"
        "  }\n"
        "}\n")
    fx = extract._extract_js_regex("svc.ts", ts)
    by = {s["name"]: s for s in fx["symbols"]}
    assert {"createClaim", "insertClaim", "ClaimService", "process"} <= set(by)
    assert by["process"]["kind"] == "method"
    assert by["process"]["parent"].endswith("::ClaimService")
    assert "ValidationError" in by["createClaim"]["raises"]
    calls = {(c["src"].split("::")[-1], c["name"]) for c in fx["calls"]}
    assert ("createClaim", "insertClaim") in calls
    assert {"cls": "svc.ts::ClaimService", "name": "BaseService"} in fx["bases"]


def test_ts_repo_gets_code_graph(tmp_path):
    """End-to-end: a git-tracked .ts repo yields a non-empty code graph via the
    stdlib backend (build.py drops the external base but keeps in-repo edges)."""
    import subprocess
    d = tmp_path / "ts"
    d.mkdir()
    subprocess.run(["git", "-C", str(d), "init", "-q"], check=True)
    (d / "a.ts").write_text("export function f(){ return g(); }\nfunction g(){ return 1; }\n")
    subprocess.run(["git", "-C", str(d), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(d), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "i"], check=True, capture_output=True)
    extract._EXTRACT_CACHE.clear()
    from omni_memory.store import Store
    s = Store(d)
    codegraph.build_code_graph(s, d)
    names = {n["name"] for n in s.code_graph()[0] if n["kind"] != "file"}
    assert {"f", "g"} <= names


def test_reconcile_flags_orphaned_source(store, repo):
    """A memory whose anchored file was DELETED at source is flagged orphaned
    (source-diff reconciliation), while a live-anchor memory stays fresh."""
    import subprocess
    from omni_memory import staleness, branch as branchmod
    from omni_memory.store import Memory
    (repo / "gone.py").write_text("def dead():\n    return 2\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "add gone"], check=True, capture_output=True)
    branchmod.full_refresh(store, repo)
    live = store.add_memory(Memory(text="Service.create_order builds the row", kind="flow",
                                   branch="main", files=["svc.py"], symbols=["create_order"]))
    orphan = store.add_memory(Memory(text="dead() returns 2", kind="fact",
                                     branch="main", files=["gone.py"], symbols=["dead"]))
    (repo / "gone.py").unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "rm gone"], check=True, capture_output=True)
    from omni_memory.graph import extract as _ex
    _ex._EXTRACT_CACHE.clear()
    branchmod.full_refresh(store, repo)
    rec = staleness.reconcile(store, repo)
    assert rec["orphaned"] >= 1
    assert store.get_memory(orphan.id)["stale"]        # deleted source → orphaned
    assert not store.get_memory(live.id)["stale"]      # live anchor → not orphaned
    # these were added via add_memory without blob shas, so the survivor resolves by
    # name but can't be content-verified → uncheckable, never inflating re-fetch %
    assert rec["uncheckable"] >= 1


def test_symbol_dossier(store, repo):
    codegraph.build_code_graph(store, repo)
    co_id = next(n["id"] for n in store.code_graph()[0] if n["name"] == "create_order")
    d = store.symbol_dossier(co_id)
    assert d["signature"].startswith("(self, user, items)")
    assert "ValidationError" in d["raises"]
    names_out = {c["name"] for c in d["calls_out"]}
    assert {"_insert", "_publish"} <= names_out
    # raw calls keep everything incl. the external ValidationError constructor
    assert {"_insert", "_publish"} <= set(d["calls"])


def test_staleness_flags_changed_symbol(store, repo):
    """Anchor a memory to create_order at commit A, change that function and commit
    B; recompute must flag it stale (git diff A..B hunk ∩ symbol range)."""
    import subprocess
    from omni_memory import branch as branchmod, staleness
    from omni_memory.store import Memory

    def git(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)

    branchmod.full_refresh(store, repo)
    anchor = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    # symbols are matched by bare name within the memory's files
    store.add_memory(Memory(text="create_order builds the row then publishes",
                            kind="flow", branch="main", files=["svc.py"],
                            symbols=["create_order"], commit_range=anchor))
    src = (repo / "svc.py").read_text().replace(
        "row = self._insert(user, items)",
        "row = self._insert(user, items)  # behavior changed")
    (repo / "svc.py").write_text(src)
    git("commit", "-aqm", "change create_order")     # staleness diffs committed history
    codegraph.build_code_graph(store, repo)
    staleness.recompute(store, repo)
    stale = store.db.execute(
        "SELECT COUNT(*) n FROM memory WHERE status='active' AND stale=1").fetchone()["n"]
    assert stale >= 1


# ── extractor blind spots: each of these silently dropped real code ──

def _ex(tmp_path, name, src):
    (tmp_path / name).write_text(src, encoding="utf-8")
    return extract.extract_file(tmp_path / name, tmp_path)


def test_bom_file_still_yields_symbols(tmp_path):
    """A UTF-8 BOM survives errors="ignore" as U+FEFF, so ast.parse raised and the
    file produced a file node and nothing else — silently, for every
    Windows-authored file in the repo."""
    r = _ex(tmp_path, "b.py", "\ufeffclass B:\n    def m(self):\n        return 2\n")
    assert {s["id"] for s in r["symbols"]} == {"b.py", "b.py::B", "b.py::B.m"}


def test_symbols_nested_in_try_and_if_are_found(tmp_path):
    """visit() only inspected DIRECT children, so `try: def helper()` and
    `if TYPE_CHECKING: class X` — both ubiquitous — produced no node at all,
    while the tree-sitter backend found them. Same file, two different graphs."""
    r = _ex(tmp_path, "a.py", "import os\n"
            "try:\n    def helper(a):\n        return join(a)\n"
            "except ImportError:\n    pass\n\n"
            "if os.environ.get('X'):\n    class Late:\n        def m(self):\n"
            "            return inner()\n\ndef top():\n    return 1\n")
    ids = {s["id"] for s in r["symbols"]}
    assert {"a.py::helper", "a.py::Late", "a.py::Late.m", "a.py::top"} <= ids


def test_nested_recursion_does_not_double_count_calls(tmp_path):
    r = _ex(tmp_path, "c.py", "try:\n    def f():\n        return g()\nexcept E:\n    pass\n")
    assert [(c["src"], c["name"]) for c in r["calls"]] == [("c.py::f", "g")]


def test_object_typed_params_are_methods_not_phantom_calls(tmp_path):
    """`\\([^;{]*\\)` excluded `{`, so `create(dto: {name: string})` never matched
    as a method — and _JS_CALL then recorded it as a call to a node that does not
    exist in the graph."""
    r = _ex(tmp_path, "s.ts", "export class Svc {\n"
            "  async create(dto: {name: string}): Promise<void> { await save(dto); }\n"
            "  destructured({a, b}) { return combine(a, b); }\n}\n")
    ids = {s["id"] for s in r["symbols"]}
    assert "s.ts::Svc.create" in ids and "s.ts::Svc.destructured" in ids
    assert "create" not in {c["name"] for c in r["calls"]}


def test_multiline_signature_keeps_its_body(tmp_path):
    """next_brace gave up after 2 lines, so a prettier-formatted signature was
    read as a brace-less arrow body: the symbol collapsed to one line and every
    call in the body was lost (nothing enclosed them)."""
    r = _ex(tmp_path, "h.ts", "export function handler(\n  req,\n  res\n) "
            "{ validate(req); return save(res); }\n")
    sym = next(s for s in r["symbols"] if s["name"] == "handler")
    assert sym["line_end"] > sym["line_start"]
    assert {"validate", "save"} <= {c["name"] for c in r["calls"]}


def test_declarations_are_not_recorded_as_calls_to_themselves(tmp_path):
    r = _ex(tmp_path, "d.ts", "const arrow = async (x) => { return doThing(x); };\n"
            "function plain(a) { return a; }\n")
    names = {c["name"] for c in r["calls"]}
    assert "async" not in names and "plain" not in names and "arrow" not in names
    assert "doThing" in names


def test_symbol_ids_use_posix_separators(tmp_path):
    """Memory anchors come from git, which emits forward slashes. Backslash ids
    meant proximity's `nid.split("::")[0] in fileset` never matched on Windows."""
    (tmp_path / "pkg").mkdir()
    r = _ex(tmp_path, "pkg/m.py", "def f():\n    return 1\n")
    assert all("\\" not in s["id"] and "\\" not in s["file"] for s in r["symbols"])
    assert "pkg/m.py::f" in {s["id"] for s in r["symbols"]}
