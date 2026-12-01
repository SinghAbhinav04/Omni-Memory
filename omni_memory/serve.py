"""Local dashboard server + JSON API.

P0 uses the stdlib http.server so `omni-memory ui` runs with zero extra deps.
The same data is exposed over MCP for agents (P1, see docs). Endpoints:
  GET /                → dashboard
  GET /api/memories    → active memories (?branch=&kind=&q=)
  GET /api/graph       → knowledge graph {nodes, edges}
  GET /api/branches    → git topology
  GET /api/commits     → commits
"""
from __future__ import annotations

import json
import os
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import branch as branchmod, gitmeta, graphbuild
from .store import Store, find_project_root

STATIC = Path(__file__).parent / "static" / "index.html"
VENDOR = Path(__file__).parent / "static" / "vendor"
#: exact filenames the dashboard is allowed to load — see static/vendor/VERSIONS.txt
_VENDOR_FILES = frozenset({"d3.min.js", "marked.min.js", "mermaid.min.js"})

# Shared with the dashboard: last known git fingerprint + when the watcher last
# rebuilt. The client polls /api/state and re-renders when `sig` moves.
_STATE = {"sig": "", "refreshed_at": 0.0}


def _handler(root: Path, port: int = 0):
    # The dashboard's write endpoints are unauthenticated by design (it's a local
    # single-user tool), so the ONLY thing standing between them and any web page
    # the user happens to have open is origin checking. Two distinct attacks:
    #   * CSRF — `fetch('/api/flush?scope=all',{method:'POST'})` from evil.com is a
    #     *simple* request (no custom headers, no body), so no preflight is issued
    #     and binding to loopback does not help. Checked via `Origin`.
    #   * DNS rebinding — evil.com re-resolves to 127.0.0.1, so the request really
    #     does come from loopback and carries no cross-origin `Origin`. Checked via
    #     `Host`, which still says `evil.com`.
    # Body endpoints additionally require application/json, which is not a
    # simple-request content type and therefore forces a preflight we can reject.
    _ALLOWED_HOSTS = {f"127.0.0.1:{port}", f"localhost:{port}",
                      f"[::1]:{port}"} if port else set()
    _ALLOWED_ORIGINS = {f"http://{h}" for h in _ALLOWED_HOSTS}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _origin_ok(self) -> bool:
            """True when this request provably originates from our own page."""
            if not _ALLOWED_HOSTS:        # port unknown (embedded/test use) → skip
                return True
            # Host defeats DNS rebinding: the browser sends the name the user typed.
            if (self.headers.get("Host") or "") not in _ALLOWED_HOSTS:
                return False
            origin = self.headers.get("Origin")
            if origin is not None:        # cross-site fetch → must match exactly
                return origin in _ALLOWED_ORIGINS
            # No Origin at all (curl, same-origin non-CORS). Fall back to Referer
            # when present; a browser always sends one of the two for a POST from
            # a page, so a request with neither is not coming from a web page.
            ref = self.headers.get("Referer")
            if ref:
                p = urlparse(ref)
                return f"{p.scheme}://{p.netloc}" in _ALLOWED_ORIGINS
            return True

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            try:
                return self._route()
            except Exception as e:  # noqa: BLE001 — never drop the connection
                try:
                    self._send(500, json.dumps({"error": str(e)}))
                except Exception:  # noqa: BLE001
                    pass

        def _body(self):
            try:
                n = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(n) if n else b""
                body = json.loads(raw or b"{}")
                # every caller does b.get(...) — a JSON array/string would 500
                return body if isinstance(body, dict) else {}
            except Exception:  # noqa: BLE001
                return {}

        def _send_vendor(self, name: str):
            """Serve a vendored JS asset. Allowlisted by exact filename rather
            than path-joined: joining attacker-controlled text under a root and
            then checking the result is how directory traversal gets shipped."""
            if name not in _VENDOR_FILES:
                return self._send(404, json.dumps({"error": "not found"}))
            path = VENDOR / name
            if not path.is_file():
                return self._send(404, json.dumps(
                    {"error": f"vendored asset {name} missing from the install"}))
            return self._send(200, path.read_bytes(), "application/javascript")

        def do_OPTIONS(self):
            # Preflight: only ever approve it for our own origin, and never echo
            # back an arbitrary Origin (that would re-open what we just closed).
            origin = self.headers.get("Origin") or ""
            if origin in _ALLOWED_ORIGINS:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send(403, json.dumps({"error": "cross-origin request refused"}))

        def do_POST(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if not self._origin_ok():
                return self._send(403, json.dumps(
                    {"error": "cross-origin request refused — the OmniMemory "
                              "dashboard only accepts writes from its own page"}))
            # Defence in depth behind the origin check: application/json is not a
            # CORS simple-request content type, so demanding it means a hostile
            # page must first pass a preflight that do_OPTIONS will refuse.
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if _ALLOWED_HOSTS and ctype.lower() != "application/json":
                return self._send(415, json.dumps(
                    {"error": "expected Content-Type: application/json"}))
            try:
                store = Store(root)
                if u.path == "/api/flush":
                    scope = q.get("scope", ["all"])[0]
                    counts = store.flush(scope)
                    _refresh(root)  # rebuild so emptied views repopulate from disk
                    return self._send(200, json.dumps({"ok": True, "flushed": counts}))
                if u.path == "/api/memory/add":
                    b = self._body()
                    from .store import Memory
                    cur, base = branchmod.scope(store, root)
                    m = store.add_memory(Memory(
                        text=(b.get("text") or "").strip(),
                        kind=b.get("kind") or "fact",
                        branch=(None if cur == "*" else cur) or "main",
                        files=b.get("files") or [], source="dashboard",
                        # without an author these never match team.write_shard's
                        # filter, so dashboard memories were silently unshareable
                        # and showed up as "(unknown)" in `share --status`
                        author=gitmeta.git_user(root),
                        evidence=b.get("evidence") or "stated"))
                    _sync_docs(store, root)
                    return self._send(200, json.dumps({"ok": True, "id": m.id}))
                if u.path == "/api/memory/update":
                    b = self._body()
                    ok = store.update_memory(b.get("id", ""), text=b.get("text"),
                                             kind=b.get("kind"), files=b.get("files"),
                                             evidence=b.get("evidence"))
                    _sync_docs(store, root)
                    return self._send(200 if ok else 404,
                                      json.dumps({"ok": ok}))
                if u.path == "/api/memory/delete":
                    b = self._body()
                    ok = store.forget(b.get("id", ""))
                    _sync_docs(store, root)
                    return self._send(200 if ok else 404, json.dumps({"ok": ok}))
                if u.path == "/api/memory/reanchor":
                    b = self._body()
                    head = gitmeta._git(root, "rev-parse", "HEAD")[:12]
                    ok = store.reanchor_memory(b.get("id", ""), commit_range=head)
                    _sync_docs(store, root)
                    return self._send(200 if ok else 404, json.dumps({"ok": ok}))
                if u.path == "/api/memory/merge":
                    b = self._body()
                    n = store.merge_memories(b.get("keep", ""), b.get("drop", []))
                    _sync_docs(store, root)
                    return self._send(200, json.dumps({"ok": True, "archived": n}))
                if u.path == "/api/conflict/resolve":
                    b = self._body()
                    n = store.resolve_conflict(b.get("id", ""), keep=not b.get("both"))
                    _sync_docs(store, root)
                    return self._send(200, json.dumps({"ok": bool(n), "resolved": n}))
                if u.path == "/api/doc/save":
                    b = self._body()
                    name = b.get("name", "")
                    # MEMORY.md is fully regenerated from the DB by digest.write_digest
                    # — which _sync_docs calls after every memory write above, and the
                    # SessionEnd hook calls too. Accepting an edit here meant the user's
                    # work was silently discarded the next time they touched a memory.
                    # (The generated header already says "do not edit by hand".)
                    if name == "MEMORY.md":
                        return self._send(409, json.dumps(
                            {"error": "MEMORY.md is generated from the memory store and "
                                      "would be overwritten on the next change — edit the "
                                      "memories themselves in the Memory tab."}))
                    if name not in ("api-map.md", "linkup.md"):
                        return self._send(400, json.dumps({"error": "bad doc name"}))
                    (store.dir / name).write_text(b.get("content", ""), encoding="utf-8")
                    return self._send(200, json.dumps({"ok": True}))
                return self._send(404, json.dumps({"error": "not found"}))
            except Exception as e:  # noqa: BLE001
                return self._send(500, json.dumps({"error": str(e)}))

        def _route(self):
            # A fresh Store (SQLite connection) per request: the threading server
            # runs requests on worker threads, and one shared connection isn't
            # safe for concurrent use (caused intermittent "Failed to fetch").
            store = Store(root)
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path in ("/", "/index.html"):
                html = STATIC.read_text(encoding="utf-8") if STATIC.exists() else "<h1>OmniMemory</h1>"
                return self._send(200, html, "text/html")
            if u.path.startswith("/vendor/"):
                return self._send_vendor(u.path[len("/vendor/"):])
            if u.path == "/api/memories":
                cur, base = branchmod.scope(store, root)
                mems = store.memories(
                    branch=None if cur == "*" else cur, base=base,
                    kinds=q.get("kind"), query=(q.get("q", [""])[0]), limit=500)
                return self._send(200, json.dumps(mems))
            if u.path == "/api/graph":
                return self._send(200, json.dumps(graphbuild.build_graph(store, root)))
            if u.path == "/api/branches":
                # Read cached topology (synced at startup). Re-syncing on every
                # request re-ran the full git snapshot + staleness recompute,
                # which hung the Repo Graph tab on large repos. Pass ?sync=1 to
                # force a refresh.
                if q.get("sync"):
                    try:
                        branchmod.sync_git(store, root)
                    except Exception:  # noqa: BLE001
                        pass
                return self._send(200, json.dumps({
                    "branches": store.branches(),
                    "current": gitmeta.current_branch(root),
                    "default": store.get_meta("default_branch", "main")}))
            if u.path == "/api/state":
                # Tiny endpoint the dashboard polls to know when to re-render.
                return self._send(200, json.dumps(_STATE))
            if u.path == "/api/meta":
                # Static-ish project facts the UI needs once (e.g. absolute repo
                # path so it can build vscode://file/… deep links to symbols).
                from . import __version__
                return self._send(200, json.dumps({
                    "root": str(root.resolve()),
                    "default_branch": store.get_meta("default_branch", "main"),
                    "version": __version__}))
            if u.path == "/api/search":
                return self._send(200, json.dumps(
                    store.search(q.get("q", [""])[0])))
            if u.path == "/api/duplicates":
                return self._send(200, json.dumps(
                    {"groups": store.duplicate_groups()}))
            if u.path == "/api/overview":
                return self._send(200, json.dumps(store.overview()))
            if u.path == "/api/commits":
                return self._send(200, json.dumps(store.commits()))
            if u.path == "/api/codegraph":
                nodes, edges = store.code_graph()
                return self._send(200, json.dumps({"nodes": nodes, "edges": edges}))
            if u.path == "/api/healthmap":
                from . import healthmap
                return self._send(200, json.dumps(healthmap.build(store, root)))
            if u.path == "/api/systemmap":
                from . import systemmap
                return self._send(200, json.dumps(systemmap.build(store, root), default=str))
            if u.path == "/api/gain":
                from . import savings
                return self._send(200, json.dumps(savings.summary(store), default=str))
            if u.path == "/api/integrity":
                return self._send(200, json.dumps(_integrity(store, root), default=str))
            if u.path == "/api/conflicts":
                return self._send(200, json.dumps({"conflicts": store.open_conflicts()}))
            if u.path == "/api/history":
                return self._send(200, json.dumps({"chain": store.history(q.get("id", [""])[0])}))
            if u.path == "/api/symbol":
                sid = q.get("id", [""])[0]
                dossier = store.symbol_dossier(sid)
                if dossier is None:
                    return self._send(404, json.dumps({"error": "unknown symbol"}))
                from .graph import extract
                dossier["emits"] = [c for c in dossier.get("calls", [])
                                    if extract.is_emit(c)]
                return self._send(200, json.dumps(dossier))
            if u.path == "/api/docs":
                docs = [{"name": n, "exists": (store.dir / n).exists()}
                        for n in ("MEMORY.md", "api-map.md", "linkup.md")]
                return self._send(200, json.dumps(docs))
            if u.path == "/api/doc":
                name = q.get("name", [""])[0]
                f = store.dir / name
                if name in ("MEMORY.md", "api-map.md", "linkup.md") and f.exists():
                    return self._send(200, f.read_text(encoding="utf-8", errors="ignore"), "text/plain; charset=utf-8")
                return self._send(404, "not found", "text/plain")
            return self._send(404, json.dumps({"error": "not found"}))

    return H


def _integrity(store: Store, root: Path) -> dict:
    """Everything `doctor` measures, as data instead of prose.

    The trust story is the product, and until now it only existed in a terminal. Each
    block is independently degradable: one of these failing must not blank the panel that
    would have told you why, so every probe is guarded on its own and reports its own
    absence rather than being dropped from the payload.
    """
    out: dict = {}
    try:
        from . import staleness
        out["provenance"] = staleness.reconcile(store, root)
    except Exception as e:  # noqa: BLE001
        out["provenance"] = {"error": str(e)}
    try:
        from . import collector
        out["collector"] = collector.liveness(store, root)
    except Exception as e:  # noqa: BLE001
        out["collector"] = {"error": str(e)}
    try:
        from . import identifier
        out["identifier"] = identifier.identifier_contract(store)
        # The loss curve is a chart, not a report line — which is exactly why it belongs
        # here and not in `doctor`. On a variable-length population the cliff is one
        # point on it, and the shape to its left is the part a single number drops.
        for p in out["identifier"].get("populations", []):
            sql = {"memory.id": "SELECT id FROM memory",
                   "code_nodes.id": "SELECT id FROM code_nodes"}.get(p["population"])
            if sql:
                p["loss_curve"] = identifier.loss_curve(
                    [r["id"] for r in store.db.execute(sql) if r["id"]])
    except Exception as e:  # noqa: BLE001
        out["identifier"] = {"error": str(e)}
    return out


def _sync_docs(store: Store, root: Path) -> None:
    """After a dashboard memory edit, regenerate the derived artifacts so the
    knowledge base and the cross-IDE AGENTS.md reflect the change immediately."""
    try:
        from . import digest, agentsmd
        digest.write_digest(store)
        agentsmd.write(store, root)
    except Exception:  # noqa: BLE001
        pass


def _refresh(root: Path) -> None:
    """One full rebuild (code graph + topology + staleness), guarded. Publishes
    the fresh signature only after the build completes, so the dashboard's poll
    never re-renders against a half-built graph."""
    try:
        branchmod.full_refresh(Store(root), root)
        _STATE["sig"] = gitmeta.state_signature(root)
        _STATE["refreshed_at"] = time.time()
    except Exception:  # noqa: BLE001
        pass


def _watch(root: Path, stop: threading.Event,
           interval: float = 2.0, cooldown: float = 3.0) -> None:
    """Poll git state and rebuild whenever it moves, so the dashboard stays live
    with zero manual commands. Throttled rather than debounced: the first change
    rebuilds right away (a new branch or a save shows within ~a poll), then we
    cool down briefly so a burst of rapid edits coalesces into one rebuild
    instead of thrashing. Runs an initial refresh on startup regardless."""
    last_sig = None
    last_build = 0.0
    while not stop.is_set():
        try:
            sig = gitmeta.state_signature(root)
        except Exception:  # noqa: BLE001
            stop.wait(interval)
            continue
        now = time.time()
        if sig != last_sig and (now - last_build) >= cooldown:
            _refresh(root)               # rebuild (also republishes _STATE)
            last_sig = sig
            last_build = time.time()
        stop.wait(interval)


def run_ui(port: int = 7777) -> int:
    root = find_project_root()
    # Continuously keep the code graph, branches, and staleness fresh in the
    # background; the dashboard just reads the results and re-renders on change.
    stop = threading.Event()
    # Bind BEFORE starting the watcher: if the port is taken there is nothing to
    # serve, and a background thread rebuilding the graph for a server that never
    # came up is pure waste.
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), _handler(root, port))
    except OSError as e:
        print(f"[!] cannot serve on 127.0.0.1:{port} ({e.strerror or e}).\n"
              f"    Another dashboard may already be running — try: "
              f"omni-memory ui --port {port + 1}")
        return 1
    threading.Thread(target=lambda: _watch(root, stop), daemon=True).start()
    url = f"http://127.0.0.1:{port}/"
    print(f"[+] OmniMemory dashboard → {url}  (Ctrl+C to stop)")
    # A host app that opens the dashboard itself (e.g. Dev House's "Open memory
    # map") sets this, so the user doesn't get the page twice.
    if not os.environ.get("OMNI_MEMORY_NO_BROWSER"):
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] dashboard stopped.")
    finally:
        stop.set()
    return 0
