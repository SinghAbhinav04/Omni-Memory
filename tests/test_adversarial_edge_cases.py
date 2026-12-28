"""Comprehensive adversarial, concurrency, and edge-case pytest suite for Omni-Memory V2.

All tests execute REAL calls (real SQLite WAL stores, real CLI subprocesses,
real AST/SQLite indexing, real local JRE + tla2tools.jar SANY/TLC checks).
Zero mocks.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

import pytest

REPO_ROOT_PROJECT = Path(__file__).resolve().parent.parent
OMNI_BIN = REPO_ROOT_PROJECT / ".venv" / "bin" / "omni-memory"
TOOLS_DIR = Path(
    "/Users/entity/.gemini/antigravity-cli/brain/bbefb667-d86f-4ace-b14e-75fe77e78676/scratch/tools"
)
JAVA_BIN = TOOLS_DIR / "jdk-21.0.13.1+2-jre" / "Contents" / "Home" / "bin" / "java"
TLA_JAR = TOOLS_DIR / "tla2tools.jar"

CORE_TABLES = frozenset({
    "scope",
    "evidence",
    "claim",
    "support",
    "active",
    "node",
    "dep",
    "model",
    "result",
    "target",
    "job",
    "applied",
})


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _init_git_repo(repo: Path, files: dict[str, str]) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _git(repo, "config", "user.email", "adv@example.com")
    _git(repo, "config", "user.name", "Adversary")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "initial commit")
    return repo


def _run_cli(
    repo: Path,
    store_dir: Path,
    args: list[str],
    *,
    stdin_text: Optional[str] = None,
    extra_env: Optional[dict[str, str]] = None,
    allow_background: bool = False,
    global_flags: Optional[list[str]] = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["OMNI_MEMORY_HOME"] = str(store_dir / "_home")
    if not allow_background:
        env["OMNI_MEMORY_NO_BACKGROUND"] = "1"
    else:
        env.pop("OMNI_MEMORY_NO_BACKGROUND", None)
    if extra_env:
        env.update(extra_env)

    cmd = [
        str(OMNI_BIN),
        "--repo",
        str(repo),
        "--store-dir",
        str(store_dir),
        *(global_flags or []),
        *args,
    ]
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


def _db_path_for(repo: Path, store_dir: Path) -> Path:
    from omni_memory import gitmeta

    rid = gitmeta.repo_id_for(repo)
    return store_dir / "repos" / rid / "v2.db"


BOOKING_FIXED_PY = (
    "def hold(confirmed, pending, capacity):\n"
    "    if confirmed + pending < capacity:\n"
    "        return confirmed, pending + 1\n"
    "    return confirmed, pending\n\n"
    "def confirm(confirmed, pending, capacity):\n"
    "    if pending > 0:\n"
    "        return confirmed + 1, pending - 1\n"
    "    return confirmed, pending\n\n"
    "def release(confirmed, pending, capacity):\n"
    "    if pending > 0:\n"
    "        return confirmed, pending - 1\n"
    "    return confirmed, pending\n"
)

BOOKING_BUGGY_PY = (
    "def hold(confirmed, pending, capacity):\n"
    "    if confirmed < capacity:\n"
    "        return confirmed, pending + 1\n"
    "    return confirmed, pending\n\n"
    "def confirm(confirmed, pending, capacity):\n"
    "    if pending > 0:\n"
    "        return confirmed + 1, pending - 1\n"
    "    return confirmed, pending\n\n"
    "def release(confirmed, pending, capacity):\n"
    "    if pending > 0:\n"
    "        return confirmed, pending - 1\n"
    "    return confirmed, pending\n"
)


# =============================================================================
# 1. SQL Injection & Special Characters
# =============================================================================


def test_sql_injection_and_special_chars_all_fields(tmp_path: Path):
    """Parameterization must hold firm against SQLi payloads in claim_id, query,
    symbol, file path, wording, quote, and event_id across real CLI & SQLite calls."""
    tricky_file = "weird'file;name.py"
    repo = _init_git_repo(
        tmp_path / "sqli_repo",
        {
            "app.py": "def guarded(x):\n    if x > 0:\n        return x - 1\n    return x\n",
            tricky_file: "def special_fn(n):\n    if n < 5:\n        return n + 1\n    return n\n",
        },
    )
    store_dir = tmp_path / "store"

    r_init = _run_cli(repo, store_dir, ["init", "--json"])
    assert r_init.returncode == 0, r_init.stderr

    sqli_claim_id = "sec'; DROP TABLE claim; --"
    sqli_event_id = "ev'; DELETE FROM applied; --"
    sqli_wording = "Rule: NEVER allow ' OR '1'='1; DROP TABLE scope; -- with 100% _wildcards_ & \"quotes\""
    sqli_quote = "quoted '; DROP TABLE evidence; --"
    sqli_symbol = "app.py::fn'; DROP TABLE node; --"

    rec_payload = {
        "contract": 1,
        "event_id": sqli_event_id,
        "claim_id": sqli_claim_id,
        "expected_version": 0,
        "kind": "rule",
        "wording": sqli_wording,
        "source_quote": sqli_quote,
        "scope": "scope'; DROP TABLE active; --",
        "exception": "except'; DROP TABLE dep; --",
        "symbols": [sqli_symbol, f"{tricky_file}::special_fn"],
    }
    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps(rec_payload),
    )
    assert r_rec.returncode == 0, r_rec.stderr
    rec_data = json.loads(r_rec.stdout)["data"]
    assert rec_data["claim_id"] == sqli_claim_id
    assert rec_data["state"] == "active"

    # Second claim to exercise SQLi in op="retire" as well
    retire_cid = "ret'; DROP TABLE support; --"
    r_rec2 = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "ev2'; DROP TABLE target; --",
            "claim_id": retire_cid,
            "expected_version": 0,
            "kind": "observation",
            "wording": "Temporary note to retire safely.",
            "symbols": ["app.py::guarded"],
        }),
    )
    assert r_rec2.returncode == 0, r_rec2.stderr

    r_ret = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "retire",
            "event_id": "ev_ret'; DROP TABLE job; --",
            "claim_id": retire_cid,
            "expected_version": 1,
            "reason": "Done'; DROP TABLE result; --",
        }),
    )
    assert r_ret.returncode == 0, r_ret.stderr
    assert json.loads(r_ret.stdout)["data"]["state"] == "retired"

    # Query context with SQLi in --query, --symbol, --file, and --claim
    r_q = _run_cli(
        repo,
        store_dir,
        ["context", "--query", "'; DROP TABLE claim; SELECT * FROM sqlite_master; --", "--json"],
    )
    assert r_q.returncode == 0, r_q.stderr

    r_sym = _run_cli(repo, store_dir, ["context", "--symbol", sqli_symbol, "--json"])
    assert r_sym.returncode == 0, r_sym.stderr

    r_file_bad = _run_cli(
        repo,
        store_dir,
        ["context", "--file", "a'; DROP TABLE dep; --.py", "--json"],
    )
    assert r_file_bad.returncode == 0, r_file_bad.stderr

    r_file_tricky = _run_cli(repo, store_dir, ["context", "--file", tricky_file, "--json"])
    assert r_file_tricky.returncode == 0, r_file_tricky.stderr
    tricky_items = json.loads(r_file_tricky.stdout)["data"]["items"]
    assert any(it["claim_id"] == sqli_claim_id for it in tricky_items)

    r_claim = _run_cli(repo, store_dir, ["context", "--claim", sqli_claim_id, "--json"])
    assert r_claim.returncode == 0, r_claim.stderr
    detail = json.loads(r_claim.stdout)["data"]
    assert detail["claim_id"] == sqli_claim_id
    assert detail["wording"] == sqli_wording
    assert detail["exception"] == "except'; DROP TABLE dep; --"

    # Verify all SQLite tables remain intact, valid, and uncorrupted
    db_path = _db_path_for(repo, store_dir)
    conn = sqlite3.connect(str(db_path))
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert CORE_TABLES.issubset(tables)
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        claim_count = conn.execute("SELECT COUNT(*) FROM claim").fetchone()[0]
        assert claim_count == 2
        applied_count = conn.execute("SELECT COUNT(*) FROM applied").fetchone()[0]
        assert applied_count == 3
    finally:
        conn.close()


# =============================================================================
# 2. Path Traversal Attacks & Malformed Imports
# =============================================================================


def test_path_traversal_context_file_and_record_symbols(tmp_path: Path):
    """Path traversal via .., absolute paths, and escaping symlinks must never
    index, hash, bind, or leak files outside repository root."""
    outside_secret = tmp_path / "outside_secret.py"
    outside_secret.write_text("SECRET_TOKEN = 'top-secret-outside'\ndef leak():\n    return 1\n", encoding="utf-8")

    repo = _init_git_repo(
        tmp_path / "trav_repo",
        {"app.py": "def ok():\n    return 1\n"},
    )
    escape_link = repo / "escape_link.py"
    escape_link.symlink_to(outside_secret)

    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    for hostile_file in [
        "../../etc/passwd",
        "/etc/passwd",
        "../outside_secret.py",
        str(outside_secret),
        "escape_link.py",
    ]:
        r = _run_cli(repo, store_dir, ["context", "--file", hostile_file, "--json"])
        assert r.returncode == 0, r.stderr
        data = json.loads(r.stdout)["data"]
        assert data["focus"]["file"] is None, f"Escape path was not rejected: {hostile_file}"
        assert data["source_pointers"] == []

    # Record symbols attempting traversal & symlink escape
    hostile_symbols = [
        "../../etc/passwd::leak",
        "/etc/passwd::leak",
        "../outside_secret.py::leak",
        "escape_link.py::leak",
        "../../etc/passwd",
        "../outside_secret.py",
        "escape_link.py",
    ]
    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "trav.ev.1",
            "claim_id": "trav.test",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Attempt hostile symbol bindings.",
            "symbols": hostile_symbols,
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr
    rec_data = json.loads(r_rec.stdout)["data"]
    assert rec_data["bindings"] == [], f"Hostile symbols must not bind: {rec_data['bindings']}"
    assert len(rec_data["ambiguities"]) == len(hostile_symbols)

    # Confirm DB has zero nodes/deps referencing outside paths or escape_link.py
    conn = sqlite3.connect(str(_db_path_for(repo, store_dir)))
    try:
        bad_nodes = conn.execute(
            "SELECT key, path FROM node WHERE key LIKE '%passwd%' OR key LIKE '%outside_secret%' OR key LIKE '%escape_link%'"
        ).fetchall()
        assert bad_nodes == [], f"Escaped paths indexed into node table: {bad_nodes}"
        bad_deps = conn.execute(
            "SELECT dependency FROM dep WHERE dependency LIKE '%passwd%' OR dependency LIKE '%outside_secret%' OR dependency LIKE '%escape_link%'"
        ).fetchall()
        assert bad_deps == [], f"Escaped paths bound in dep table: {bad_deps}"
    finally:
        conn.close()


def test_path_traversal_ir_binding(tmp_path: Path):
    """IR validate_ir must reject .., absolute paths, and escaping symlinks in action binding."""
    from omni_memory import model

    outside = tmp_path / "outside.py"
    outside.write_text("def bad(): pass\n", encoding="utf-8")
    repo = _init_git_repo(tmp_path / "ir_trav_repo", {"app.py": "def ok(): pass\n"})
    (repo / "escape_link.py").symlink_to(outside)

    def _make_ir(binding: str) -> dict[str, Any]:
        return {
            "ir_version": 1,
            "module": "TravTest",
            "constants": {},
            "variables": {"x": [0, 2]},
            "init": {"x": 0},
            "actions": [
                {
                    "name": "Step",
                    "binding": binding,
                    "guard": ["lt", "x", 2],
                    "updates": {"x": ["add", "x", 1]},
                    "frame": [],
                }
            ],
            "search": {"max_successful_actions": 2},
            "properties": [{"claim_id": "t.1", "version": 1, "name": "Ok", "expr": ["le", "x", 2]}],
        }

    for bad_binding in [
        "../../etc/passwd::hold",
        "/etc/passwd::hold",
        "sub/../../outside.py::bad",
        "escape_link.py::bad",
    ]:
        with pytest.raises(model.IRValidationError) as exc_info:
            model.validate_ir(_make_ir(bad_binding), repo_root=repo)
        assert exc_info.value.code == "out_of_root_binding", (
            f"Expected out_of_root_binding for {bad_binding!r}, got {exc_info.value.code}"
        )


def test_path_traversal_ir_binding_symlink_without_colon(tmp_path: Path):
    """IR validate_ir must also reject an escaping symlink binding even when '::' is omitted."""
    from omni_memory import model

    outside = tmp_path / "outside.py"
    outside.write_text("def bad(): pass\n", encoding="utf-8")
    repo = _init_git_repo(tmp_path / "ir_trav_sym_repo", {"app.py": "def ok(): pass\n"})
    (repo / "escape_link.py").symlink_to(outside)

    ir = {
        "ir_version": 1,
        "module": "TravSymTest",
        "constants": {},
        "variables": {"x": [0, 2]},
        "init": {"x": 0},
        "actions": [
            {
                "name": "Step",
                "binding": "escape_link.py",  # symlink escape WITHOUT :: delimiter
                "guard": ["lt", "x", 2],
                "updates": {"x": ["add", "x", 1]},
                "frame": [],
            }
        ],
        "search": {"max_successful_actions": 2},
        "properties": [{"claim_id": "t.1", "version": 1, "name": "Ok", "expr": ["le", "x", 2]}],
    }
    with pytest.raises(model.IRValidationError) as exc_info:
        model.validate_ir(ir, repo_root=repo)
    assert exc_info.value.code == "out_of_root_binding"


def test_path_traversal_init_import_specular_symlinks_and_dotdot(tmp_path: Path):
    """init --import-specular must reject direct symlinks, escaping directory symlinks,
    non-existent .. traversal paths, and never resolve .. anchors in instrumentation-spec.md."""
    repo = _init_git_repo(tmp_path / "spec_repo", {"app.py": "def run(): return 1\n"})
    store_dir = tmp_path / "store"
    outside_secret = tmp_path / "secret_file.txt"
    outside_secret.write_text("TOP SECRET", encoding="utf-8")

    # 1. Direct symlink inside specular dir -> exit 2
    spec_sym_file = tmp_path / "spec_sym_file"
    (spec_sym_file / "spec").mkdir(parents=True)
    (spec_sym_file / "modeling-brief.md").write_text("# Brief\n", encoding="utf-8")
    (spec_sym_file / "spec" / "Trace.tla").symlink_to(outside_secret)

    r1 = _run_cli(repo, store_dir, ["init", "--import-specular", str(spec_sym_file), "--json"])
    assert r1.returncode == 2
    assert "Refused symlink" in r1.stderr

    # 2. Escaping directory symlink (`spec -> ../outside_spec_dir`) -> exit 2
    outside_dir = tmp_path / "outside_spec_dir"
    outside_dir.mkdir()
    (outside_dir / "base.tla").write_text("---- MODULE base ----\n====\n", encoding="utf-8")
    spec_sym_dir = tmp_path / "spec_sym_dir"
    spec_sym_dir.mkdir()
    (spec_sym_dir / "modeling-brief.md").write_text("# Brief\n", encoding="utf-8")
    (spec_sym_dir / "spec").symlink_to(outside_dir)

    r2 = _run_cli(repo, store_dir, ["init", "--import-specular", str(spec_sym_dir), "--json"])
    assert r2.returncode == 2
    assert "Refused symlink" in r2.stderr

    # 3. Non-existent `..` traversal path -> exit 2
    r3 = _run_cli(
        repo,
        store_dir,
        ["init", "--import-specular", str(repo / ".." / ".." / "nonexistent_specular_xyz"), "--json"],
    )
    assert r3.returncode == 2

    # 4. Valid specular dir with `..` source anchor inside instrumentation-spec.md -> never escapes repo!
    outside_py = tmp_path / "outside_target.py"
    outside_py.write_text("def secret(): pass\n", encoding="utf-8")
    spec_anchor = tmp_path / "spec_anchor"
    (spec_anchor / "spec").mkdir(parents=True)
    (spec_anchor / "spec" / "instrumentation-spec.md").write_text(
        "Map `../outside_target.py::secret` and `app.py::run`.\n",
        encoding="utf-8",
    )
    r4 = _run_cli(repo, store_dir, ["init", "--import-specular", str(spec_anchor), "--json"])
    assert r4.returncode == 0, r4.stderr
    anchors = json.loads(r4.stdout)["data"]["specular_import"]["source_anchors"]
    bad_anchor = next(a for a in anchors if "outside_target.py" in a["ref"])
    assert bad_anchor["resolved"] is None
    assert bad_anchor["status"] == "missing_in_current_source"
    good_anchor = next(a for a in anchors if a["ref"] == "app.py")
    assert good_anchor["resolved"] == "app.py"
    assert good_anchor["status"] == "resolved"


def test_init_import_v1_malformed_sqlite_cleanly_rejected(tmp_path: Path):
    """init --import-v1 must cleanly return exit code 2 (no traceback) for garbage bytes
    and valid SQLite DBs missing the V1 `memory` table, leaving source bytes untouched."""
    repo = _init_git_repo(tmp_path / "v1_mal_repo", {"app.py": "def ok(): return 1\n"})
    store_dir = tmp_path / "store"

    # 1. Malformed non-SQLite garbage file -> exit 2, original bytes preserved
    garbage = tmp_path / "garbage.db"
    garbage_bytes = b"NOT_A_SQLITE_DATABASE_HEADER\x00\xff\xfe" * 20
    garbage.write_bytes(garbage_bytes)
    r_garb = _run_cli(repo, store_dir, ["init", "--import-v1", str(garbage), "--json"])
    assert r_garb.returncode == 2, f"Expected exit 2, got {r_garb.returncode}; stderr:\n{r_garb.stderr}"
    assert "Traceback" not in r_garb.stderr
    assert garbage.read_bytes() == garbage_bytes

    # 2. Valid SQLite DB missing the V1 `memory` table -> exit 2
    wrong_schema = tmp_path / "wrong_schema.db"
    c = sqlite3.connect(str(wrong_schema))
    c.execute("CREATE TABLE unrelated(id INTEGER PRIMARY KEY, val TEXT)")
    c.commit()
    c.close()
    r_wrong = _run_cli(repo, store_dir, ["init", "--import-v1", str(wrong_schema), "--json"])
    assert r_wrong.returncode == 2, f"Expected exit 2, got {r_wrong.returncode}; stderr:\n{r_wrong.stderr}"
    assert "Traceback" not in r_wrong.stderr


def test_init_import_v1_nonexistent_path_cleanly_rejected(tmp_path: Path):
    """init --import-v1 must cleanly return exit code 2 (no unhandled FileNotFoundError traceback!)
    for non-existent files and empty directories without omni.db."""
    repo = _init_git_repo(tmp_path / "v1_miss_repo", {"app.py": "def ok(): return 1\n"})
    store_dir = tmp_path / "store"

    missing_db = tmp_path / "does_not_exist" / "omni.db"
    r_miss = _run_cli(repo, store_dir, ["init", "--import-v1", str(missing_db), "--json"])
    assert r_miss.returncode == 2, f"Expected exit 2, got {r_miss.returncode}; stderr:\n{r_miss.stderr}"
    assert "Traceback" not in r_miss.stderr

    empty_dir = tmp_path / "empty_v1_dir"
    empty_dir.mkdir()
    r_dir = _run_cli(repo, store_dir, ["init", "--import-v1", str(empty_dir), "--json"])
    assert r_dir.returncode == 2, f"Expected exit 2, got {r_dir.returncode}; stderr:\n{r_dir.stderr}"
    assert "Traceback" not in r_dir.stderr


# =============================================================================
# 3. Unicode NFC/NFD Normalization, Duplicate JSON Keys & Floats
# =============================================================================


def test_ir_parser_rejects_duplicate_keys_nfc_nfd_collisions_and_floats():
    """IR parser must reject duplicate JSON keys (including NFC/NFD collisions) and all floats."""
    from omni_memory import model

    # Duplicate ASCII keys (top-level & nested)
    for dup_json in [
        '{"a": 1, "a": 2}',
        '{"outer": {"x": 1, "x": 2}}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}',  # NFC vs NFD key collision!
    ]:
        with pytest.raises(model.IRValidationError) as exc:
            model.parse_strict_json(dup_json)
        assert exc.value.code == "duplicate_key", f"Failed for {dup_json!r}"

    # Floats (decimal, whole-number float, scientific notation, negative zero, nested)
    for flt_json in [
        '{"x": 1.5}',
        '{"x": 1.0}',
        '{"x": 1e3}',
        '{"x": -0.0}',
        '{"arr": [1, 2, 3.14]}',
    ]:
        with pytest.raises(model.IRValidationError) as exc:
            model.parse_strict_json(flt_json)
        assert exc.value.code == "float_rejected", f"Failed for {flt_json!r}"

    # Python float passed directly to canonical_ir_bytes / validate_ir
    with pytest.raises(model.IRValidationError) as exc:
        model.canonical_ir_bytes({"val": 2.0})
    assert exc.value.code == "float_rejected"


def test_ir_canonical_hashing_unicode_nfc_nfd_equivalence():
    """Canonically equivalent NFC and NFD Unicode strings in IR must hash identically."""
    from omni_memory import model, tla

    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd

    def _ir(label: str) -> dict[str, Any]:
        return {
            "ir_version": 1,
            "module": "UnicodeMod",
            "constants": {"cap": 2},
            "variables": {"count": [0, 3]},
            "init": {"count": 0},
            "actions": [
                {
                    "name": "Inc",
                    "binding": "app.py::inc",
                    "guard": ["lt", "count", "cap"],
                    "updates": {"count": ["add", "count", 1]},
                    "frame": [],
                }
            ],
            "assumptions": [f"Single {label} pool"],
            "search": {"max_successful_actions": 2},
            "properties": [
                {"claim_id": f"{label}.cap", "version": 1, "name": "WithinCap", "expr": ["le", "count", "cap"]}
            ],
        }

    ir_nfc = _ir(nfc)
    ir_nfd = _ir(nfd)
    assert model.canonical_ir_bytes(ir_nfc) == model.canonical_ir_bytes(ir_nfd)
    assert model.semantic_model_digest(ir_nfc) == model.semantic_model_digest(ir_nfd)
    assert tla.compile_ir(ir_nfc).model_digest == tla.compile_ir(ir_nfd).model_digest


def test_claim_wording_and_quote_unicode_nfc_nfd(tmp_path: Path):
    """Unicode NFC/NFD equivalence must hold when authenticating source_quote against
    a registered user turn, and non-ASCII wording must persist cleanly."""
    from omni_memory import claims, config, gitmeta
    from omni_memory.store import V2Store, store_path_for_repo

    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd

    repo = _init_git_repo(tmp_path / "uni_repo", {"app.py": "def serve(): return 1\n"})
    settings = config.load_settings(store_dir=tmp_path / "store")
    db_path, rid = store_path_for_repo(repo, settings)

    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))

        # Turn registered in NFC, agent supplies quote in NFD
        store.register_turn(scope.id, "turn.nfc.1", "user", f"Never exceed {nfc} seat capacity.")
        rec1 = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "uni.ev.1",
                "claim_id": "unicode.nfc_turn_nfd_quote",
                "expected_version": 0,
                "kind": "rule",
                "wording": f"Never exceed {nfd} seat capacity — strict.",
                "turn_ref": "turn.nfc.1",
                "source_quote": f"exceed {nfd} seat capacity",
                "symbols": ["app.py::serve"],
            },
            repo_root=repo,
            direct_user=False,
        )
        assert rec1["authority"] == "user_stated", (
            f"NFC turn vs NFD quote failed speaker verification: {rec1}"
        )
        assert rec1["state"] == "active"
        assert "quote_not_found_in_registered_turn" not in rec1["warnings"]

        # Reverse: turn registered in NFD, agent supplies quote in NFC
        store.register_turn(scope.id, "turn.nfd.2", "user", f"Always keep {nfd} audit logs.")
        rec2 = claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "uni.ev.2",
                "claim_id": "unicode.nfd_turn_nfc_quote",
                "expected_version": 0,
                "kind": "rule",
                "wording": f"Always keep {nfc} audit logs.",
                "turn_ref": "turn.nfd.2",
                "source_quote": f"keep {nfc} audit logs",
                "symbols": ["app.py::serve"],
            },
            repo_root=repo,
            direct_user=False,
        )
        assert rec2["authority"] == "user_stated", (
            f"NFD turn vs NFC quote failed speaker verification: {rec2}"
        )
        assert rec2["state"] == "active"


# =============================================================================
# 4. Negative Int Domains, Bool, Enum Lifecycle & Ternary `if` with REAL TLC
# =============================================================================


def test_negative_int_bool_enum_ternary_compiled_and_verified_real_tlc():
    """Negative integer domain [-5, 5] (-> EXTENDS Integers), boolean variables,
    enum lifecycle states, and ternary ['if', cond, then, else] verified with REAL JRE + TLC."""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file(), (
        f"Real JRE ({JAVA_BIN}) and tla2tools.jar ({TLA_JAR}) are required."
    )
    from omni_memory import checks, config, tla

    settings = config.load_settings(java_path=JAVA_BIN, tla_jar=TLA_JAR)

    # 1. SAFE model combining [-5, 5], bool, enum lifecycle, negative integer literal, and ternary if
    safe_ir = {
        "ir_version": 1,
        "module": "LedgerLifecycle",
        "constants": {"debit_amt": 2},
        "variables": {
            "balance": [-5, 5],
            "locked": "bool",
            "phase": {"enum": ["draft", "open", "closed"]},
        },
        "init": {"balance": 0, "locked": False, "phase": "draft"},
        "actions": [
            {
                "name": "OpenLedger",
                "binding": "ledger.py::open_ledger",
                "guard": ["eq", "phase", ["enum", "draft"]],
                "updates": {"phase": ["enum", "open"]},
                "frame": ["balance", "locked"],
            },
            {
                "name": "ToggleLock",
                "binding": "ledger.py::toggle_lock",
                "guard": ["eq", "phase", ["enum", "open"]],
                "updates": {"locked": ["not", "locked"]},
                "frame": ["balance", "phase"],
            },
            {
                "name": "ApplyDebit",
                "binding": "ledger.py::apply_debit",
                "guard": ["and", ["eq", "phase", ["enum", "open"]], ["ge", "balance", 0]],
                "updates": {
                    "balance": ["if", "locked", "balance", ["sub", "balance", "debit_amt"]],
                },
                "frame": ["locked", "phase"],
            },
            {
                "name": "CloseLedger",
                "binding": "ledger.py::close_ledger",
                "guard": ["eq", "phase", ["enum", "open"]],
                "updates": {"phase": ["enum", "closed"], "locked": True},
                "frame": ["balance"],
            },
        ],
        "search": {"max_successful_actions": 4},
        "properties": [
            {
                "claim_id": "ledger.floor",
                "version": 1,
                "name": "FloorAndLockInvariant",
                "expr": [
                    "and",
                    ["ge", "balance", -2],
                    ["if", ["eq", "phase", ["enum", "closed"]], "locked", True],
                ],
            }
        ],
    }

    compiled_safe = tla.compile_ir(safe_ir)
    assert "EXTENDS Integers" in compiled_safe.tla_source
    assert "balance \\in -5..5" in compiled_safe.tla_source
    assert "locked \\in BOOLEAN" in compiled_safe.tla_source
    assert '{"draft", "open", "closed"}' in compiled_safe.tla_source
    assert "IF locked THEN balance ELSE (balance - debit_amt)" in compiled_safe.tla_source

    res_safe = checks.run_compiled_check(compiled_safe, settings)
    assert res_safe["verdict"] == "complete", res_safe
    assert res_safe["detail"]["sany_ok"] is True
    assert res_safe["detail"]["trigger_reachable"] is True
    assert res_safe["detail"]["states_generated"] > 5
    assert res_safe["witness"] is None

    # 2. VIOLATING model: weak guard allows balance to go to -4 (< -2)
    viol_ir = {
        **safe_ir,
        "module": "LedgerViolation",
        "actions": [
            {
                **a,
                "guard": ["and", ["eq", "phase", ["enum", "open"]], ["ge", "balance", -2]],
            }
            if a["name"] == "ApplyDebit"
            else a
            for a in safe_ir["actions"]
        ],
    }
    compiled_viol = tla.compile_ir(viol_ir)
    res_viol = checks.run_compiled_check(compiled_viol, settings)
    assert res_viol["verdict"] == "counterexample", res_viol
    assert res_viol["detail"]["violated_property"] == "FloorAndLockInvariant"
    assert res_viol["witness"] is not None
    assert res_viol["witness"]["steps"][-1]["state"]["balance"] == "-4"

    # 3. DOMAIN OVERFLOW model: balance drops to -6 outside [-5, 5] -> TypeOK violation (no silent clipping!)
    overflow_ir = {
        **safe_ir,
        "module": "LedgerOverflow",
        "constants": {"debit_amt": 3},
        "properties": [
            {
                "claim_id": "ledger.floor",
                "version": 1,
                "name": "FloorAndLockInvariant",
                "expr": ["ge", "balance", -5],
            }
        ],
        "actions": [
            {
                **a,
                "guard": ["eq", "phase", ["enum", "open"]],
            }
            if a["name"] == "ApplyDebit"
            else a
            for a in safe_ir["actions"]
        ],
    }
    compiled_ov = tla.compile_ir(overflow_ir)
    res_ov = checks.run_compiled_check(compiled_ov, settings)
    assert res_ov["verdict"] == "counterexample", res_ov
    assert res_ov["detail"]["violated_property"] == "TypeOK"
    assert res_ov["witness"]["steps"][-1]["state"]["balance"] == "-6"


def test_negative_integer_constant_in_ir_verified_real_tlc():
    """Negative integer constants declared in IR (accepted by validate_ir and detected by
    tla.compile_ir for EXTENDS Integers) must compile to valid TLC config syntax."""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    from omni_memory import checks, config, tla

    settings = config.load_settings(java_path=JAVA_BIN, tla_jar=TLA_JAR)
    neg_const_ir = {
        "ir_version": 1,
        "module": "NegConstLedger",
        "constants": {"min_bal": -2},
        "variables": {"balance": [-5, 5]},
        "init": {"balance": 0},
        "actions": [
            {
                "name": "Dec",
                "binding": "ledger.py::dec",
                "guard": ["gt", "balance", "min_bal"],
                "updates": {"balance": ["sub", "balance", 1]},
                "frame": [],
            }
        ],
        "search": {"max_successful_actions": 3},
        "properties": [
            {"claim_id": "ledger.negconst", "version": 1, "name": "AboveFloor", "expr": ["ge", "balance", "min_bal"]}
        ],
    }
    compiled = tla.compile_ir(neg_const_ir)
    assert "EXTENDS Integers" in compiled.tla_source
    res = checks.run_compiled_check(compiled, settings)
    assert res["verdict"] == "complete", res
    assert res["detail"]["trigger_reachable"] is True


# =============================================================================
# 5. Mandatory Overflow Cursor Pagination & expand_before_relying
# =============================================================================


def test_mandatory_overflow_cursor_pagination_and_staleness(tmp_path: Path):
    """More than max_items mandatory rules must paginate cleanly via cursor with zero loss,
    and stale cursors must reject after file modification."""
    repo = _init_git_repo(tmp_path / "page_repo", {"policy.py": "def enforce(): return True\n"})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    expected_ids = [f"pol.rule.{i:02d}" for i in range(9)]
    batch = [
        {
            "contract": 1,
            "event_id": f"pg.ev.{i}",
            "claim_id": cid,
            "expected_version": 0,
            "kind": "rule",
            "wording": f"Mandatory policy #{i}: always check guard {i}.",
            "symbols": ["policy.py::enforce"],
        }
        for i, cid in enumerate(expected_ids)
    ]
    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps(batch),
    )
    assert r_rec.returncode == 0, r_rec.stderr

    # Page 1 (use generous budget so max_items=5 is what triggers pagination)
    r_p1 = _run_cli(
        repo,
        store_dir,
        ["context", "--file", "policy.py", "--json"],
        global_flags=["--context-chars", "4000"],
    )
    assert r_p1.returncode == 0, r_p1.stderr
    d1 = json.loads(r_p1.stdout)["data"]
    assert len(d1["items"]) == 5
    assert d1["overflow_count"] == 4
    assert d1["cursor"] is not None

    # Page 2 via cursor
    r_p2 = _run_cli(repo, store_dir, ["context", "--cursor", d1["cursor"], "--json"])
    assert r_p2.returncode == 0, r_p2.stderr
    d2 = json.loads(r_p2.stdout)["data"]
    assert d2["valid"] is True
    assert len(d2["items"]) == 4
    assert d2["overflow_count"] == 0
    assert d2["cursor"] is None

    collected = [it["claim_id"] for it in d1["items"]] + [it["claim_id"] for it in d2["items"]]
    assert sorted(collected) == expected_ids

    # Mutate policy.py -> old cursor MUST report staleness
    (repo / "policy.py").write_text("def enforce(): return False\n", encoding="utf-8")
    r_stale = _run_cli(repo, store_dir, ["context", "--cursor", d1["cursor"], "--json"])
    assert r_stale.returncode == 0, r_stale.stderr
    d_stale = json.loads(r_stale.stdout)["data"]
    assert d_stale["valid"] is False
    assert d_stale["reason"] == "snapshot_changed_pull_fresh_context"


def test_expand_before_relying_never_truncates_negation_or_exception(tmp_path: Path):
    """When a mandatory rule with negation/exception exceeds --context-chars, context must emit
    expand_before_relying=True + overflow cursor and NEVER truncate negation or exception."""
    repo = _init_git_repo(tmp_path / "exp_repo", {"auth.py": "def verify_sig(req): return True\n"})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    full_wording = (
        "NEVER bypass cryptographic HMAC-SHA256 signature verification on incoming webhook payloads "
        "regardless of source IP, retry headers, or load-balancer forwarding flags across all endpoints."
    )
    full_exception = (
        "EXCEPT during isolated local unit tests when OMNI_TEST_NO_SIG=1 is explicitly set "
        "on loopback 127.0.0.1 with mock transport."
    )

    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "exp.ev.1",
            "claim_id": "auth.hmac_mandatory",
            "expected_version": 0,
            "kind": "rule",
            "wording": full_wording,
            "exception": full_exception,
            "scope": "all HTTP webhook handlers in auth.py",
            "symbols": ["auth.py::verify_sig"],
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr

    # Tight budget (minimum allowed by config.py is 200 chars, well below item cost ~400+ chars)
    r_ctx = _run_cli(
        repo,
        store_dir,
        ["context", "--file", "auth.py", "--json"],
        global_flags=["--context-chars", "200"],
    )
    assert r_ctx.returncode == 0, r_ctx.stderr
    data = json.loads(r_ctx.stdout)["data"]
    assert len(data["items"]) == 1
    item = data["items"][0]
    assert item["claim_id"] == "auth.hmac_mandatory"
    assert item["expand_before_relying"] is True
    # Must NOT include truncated partial wording or exception!
    assert "wording" not in item
    assert "exception" not in item
    assert "auth.hmac_mandatory" in item["notice"]
    assert data["overflow_count"] >= 1
    assert data["cursor"] is not None

    # Expanding via --claim returns FULL untruncated wording & exception
    r_full = _run_cli(repo, store_dir, ["context", "--claim", "auth.hmac_mandatory", "--json"])
    assert r_full.returncode == 0, r_full.stderr
    detail = json.loads(r_full.stdout)["data"]
    assert detail["wording"] == full_wording
    assert detail["exception"] == full_exception

    # Resuming via --cursor also returns FULL untruncated wording & exception
    r_cur = _run_cli(repo, store_dir, ["context", "--cursor", data["cursor"], "--json"])
    assert r_cur.returncode == 0, r_cur.stderr
    cur_data = json.loads(r_cur.stdout)["data"]
    assert cur_data["valid"] is True
    assert cur_data["items"][0]["wording"] == full_wording
    assert cur_data["items"][0]["exception"] == full_exception


# =============================================================================
# 6. Concurrent Multi-Process WAL SQLite Writers & Readers (6 Subprocesses)
# =============================================================================


def test_concurrent_six_subprocesses_record_and_context_wal(tmp_path: Path):
    """6 parallel subprocesses (4 record writers + 2 context readers) hitting the same
    WAL SQLite store simultaneously must produce zero 'database is locked' errors
    and commit every single record cleanly."""
    repo = _init_git_repo(
        tmp_path / "conc_repo",
        {"app.py": "def work(x):\n    if x > 0:\n        return x - 1\n    return x\n"},
    )
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    env = os.environ.copy()
    env["OMNI_MEMORY_HOME"] = str(store_dir / "_home")
    env["OMNI_MEMORY_NO_BACKGROUND"] = "1"

    base_cmd = [str(OMNI_BIN), "--repo", str(repo), "--store-dir", str(store_dir)]

    # Run 2 consecutive bursts of 6 simultaneous subprocesses (4 batch writers + 2 readers)
    total_expected_claims: list[str] = []
    for burst in range(2):
        procs: list[tuple[str, subprocess.Popen[str], Optional[str]]] = []
        for w in range(4):
            batch = []
            for k in range(3):
                cid = f"conc.b{burst}.w{w}.k{k}"
                total_expected_claims.append(cid)
                batch.append({
                    "contract": 1,
                    "event_id": f"conc.ev.b{burst}.w{w}.k{k}",
                    "claim_id": cid,
                    "expected_version": 0,
                    "kind": "rule",
                    "wording": f"Concurrent rule burst={burst} writer={w} item={k}.",
                    "symbols": ["app.py::work"],
                })
            p = subprocess.Popen(
                [*base_cmd, "record", "--stdin", "--direct-user", "--json"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            procs.append((f"writer-{burst}-{w}", p, json.dumps(batch)))

        for r in range(2):
            p = subprocess.Popen(
                [*base_cmd, "context", "--file", "app.py", "--json"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            procs.append((f"reader-{burst}-{r}", p, None))

        # Feed writer stdins immediately so all 6 processes contend at once
        for _, p, payload in procs:
            if payload is not None and p.stdin is not None:
                p.stdin.write(payload)
                p.stdin.close()

        for name, p, payload in procs:
            out, err = p.communicate(timeout=30)
            combined = f"{out}\n{err}".lower()
            assert "database is locked" not in combined, f"{name} hit lock error:\n{err}"
            assert "operationalerror" not in combined, f"{name} hit OperationalError:\n{err}"
            assert p.returncode == 0, f"{name} failed rc={p.returncode}:\nstdout={out}\nstderr={err}"
            parsed = json.loads(out)
            assert parsed["contract"] == 1
            if payload is not None:
                assert parsed["data"]["batch"] is True
                assert len(parsed["data"]["receipts"]) == 3

    # Verify all 24 claims committed cleanly and DB integrity is 100% ok
    conn = sqlite3.connect(str(_db_path_for(repo, store_dir)))
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        found_ids = sorted(r[0] for r in conn.execute("SELECT id FROM claim").fetchall())
        assert found_ids == sorted(total_expected_claims)
    finally:
        conn.close()


# =============================================================================
# 7. Rolling-Hour CPU Budget Exhaustion (--repo-hour-seconds)
# =============================================================================


def test_rolling_hour_cpu_budget_exhaustion_pauses_queued_jobs(tmp_path: Path):
    """When rolling-hour checker CPU meets/exceeds --repo-hour-seconds, queued jobs
    must transition to 'paused' instead of tight-loop retrying."""
    from omni_memory import claims, config, gitmeta, index, worker
    from omni_memory.store import V2Store, store_path_for_repo

    repo = _init_git_repo(tmp_path / "budget_repo", {"booking.py": BOOKING_FIXED_PY})
    store_dir = tmp_path / "store"
    settings = config.load_settings(
        store_dir=store_dir,
        java_path=JAVA_BIN,
        tla_jar=TLA_JAR,
        repo_hour_seconds=5,
    )
    db_path, rid = store_path_for_repo(repo, settings)

    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)

        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "bud.ev.1",
                "claim_id": "booking.capacity",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Pending + confirmed <= capacity",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )

        # Schedule without waiting and without spawning detached worker
        settings_no_bg = config.Settings(
            data_root=settings.data_root,
            store_dir=settings.store_dir,
            java_path=settings.java_path,
            tla_jar=settings.tla_jar,
            repo_hour_seconds=5,
            allow_background_worker=False,
        )
        sched = worker.run_check_command(
            store, scope, repo, settings_no_bg, claim_id="booking.capacity", wait=False
        )
        assert len(sched["scheduled"]) == 1
        job_id = sched["scheduled"][0]["job_id"]

        # Exhaust the rolling-hour checker budget (6000 ms >= 5000 ms)
        store.record_budget(scope.id, "tlc", cpu_ms=6000)
        assert store.rolling_checker_ms() >= 5000

        # Verify CLI --repo-hour-seconds 5 reports budget & setting accurately
        r_stat = _run_cli(
            repo,
            store_dir,
            ["check", "--status", "--json"],
            global_flags=["--repo-hour-seconds", "5"],
        )
        assert r_stat.returncode == 0, r_stat.stderr
        stat_data = json.loads(r_stat.stdout)["data"]
        assert stat_data["settings"]["repo_hour_seconds"] == 5
        assert stat_data["budget"]["rolling_hour_checker_ms"] >= 6000

        # Repeatedly invoke lease_next_job / drain_jobs: job MUST become 'paused', attempts MUST stay 0!
        for _ in range(5):
            assert worker.lease_next_job(store, scope.id, settings_no_bg) is None
            assert worker.drain_jobs(store, scope.id, settings_no_bg) == []

        jrow = store.conn.execute("SELECT state, attempts FROM job WHERE id = ?", (job_id,)).fetchone()
        assert jrow["state"] == "paused"
        assert jrow["attempts"] == 0


def test_cli_repo_hour_seconds_propagates_to_detached_worker(tmp_path: Path):
    """CLI `omni-memory --repo-hour-seconds 5 check` must propagate the budget limit to
    any detached background worker so exhausted budgets pause jobs instead of executing them."""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    from omni_memory import claims, config, gitmeta, index
    from omni_memory.store import V2Store, store_path_for_repo

    repo = _init_git_repo(tmp_path / "bg_budget_repo", {"booking.py": BOOKING_FIXED_PY})
    store_dir = tmp_path / "store"
    settings = config.load_settings(store_dir=store_dir, java_path=JAVA_BIN, tla_jar=TLA_JAR)
    db_path, rid = store_path_for_repo(repo, settings)

    with V2Store(db_path, repo_root=repo, repo_id=rid) as store:
        scope = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, scope, repo)
        scope = store.get_scope(scope.id)
        claims.apply_record(
            store,
            scope,
            {
                "contract": 1,
                "event_id": "bgb.ev.1",
                "claim_id": "booking.capacity",
                "expected_version": 0,
                "kind": "rule",
                "wording": "Pending + confirmed <= capacity",
                "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "requests_model": True,
            },
            repo_root=repo,
            direct_user=True,
        )
        # Exhaust 5-second rolling-hour budget (6000 ms) BEFORE invoking CLI check
        store.record_budget(scope.id, "tlc", cpu_ms=6000)

    # Run real CLI check with --repo-hour-seconds 5 and background worker ENABLED (no env override!)
    r_chk = _run_cli(
        repo,
        store_dir,
        ["check", "booking.capacity", "--json"],
        allow_background=True,
        global_flags=[
            "--repo-hour-seconds",
            "5",
            "--java-path",
            str(JAVA_BIN),
            "--tla-jar",
            str(TLA_JAR),
        ],
    )
    assert r_chk.returncode == 0, r_chk.stderr
    job_id = json.loads(r_chk.stdout)["data"]["scheduled"][0]["job_id"]

    # Give detached worker up to 3 seconds to pick up or pause the job
    deadline = time.monotonic() + 3.0
    final_state = "queued"
    attempts = 0
    while time.monotonic() < deadline:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute("SELECT state, attempts FROM job WHERE id = ?", (job_id,)).fetchone()
        conn.close()
        if row is not None:
            final_state, attempts = row[0], row[1]
            if final_state in ("paused", "done"):
                break
        time.sleep(0.2)

    assert final_state == "paused", (
        f"Detached worker ignored --repo-hour-seconds 5: job state={final_state!r}, attempts={attempts}"
    )
    assert attempts == 0


# =============================================================================
# 8. op="propose_model" Rejections & Valid Action Patches
# =============================================================================


def test_propose_model_rejects_stale_and_property_mutation_accepts_action_patch(tmp_path: Path):
    """op='propose_model' must reject stale snapshot, stale prior_model_digest, and
    property mutation attempts, while accepting valid action patches."""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo = _init_git_repo(tmp_path / "prop_repo", {"booking.py": BOOKING_BUGGY_PY})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    pred = ["le", ["add", "confirmed", "pending"], "capacity"]
    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "pm.rule.1",
            "claim_id": "booking.capacity",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Pending + confirmed <= capacity",
            "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
            "predicate": pred,
            "requests_model": True,
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr
    snap = json.loads(r_rec.stdout)["snapshot"]

    base_ir = {
        "ir_version": 1,
        "module": "BookingModel",
        "constants": {"capacity": 1},
        "variables": {"confirmed": [0, 3], "pending": [0, 3]},
        "init": {"confirmed": 0, "pending": 0},
        "actions": [
            {
                "name": "Hold",
                "binding": "booking.py::hold",
                "guard": ["lt", "confirmed", "capacity"],  # buggy guard
                "updates": {"pending": ["add", "pending", 1]},
                "frame": ["confirmed"],
            },
            {
                "name": "Confirm",
                "binding": "booking.py::confirm",
                "guard": ["gt", "pending", 0],
                "updates": {"confirmed": ["add", "confirmed", 1], "pending": ["sub", "pending", 1]},
                "frame": [],
            },
        ],
        "search": {"max_successful_actions": 2},
        "properties": [
            {"claim_id": "booking.capacity", "version": 1, "name": "BookingCap", "expr": pred}
        ],
    }

    # 1. Valid initial proposal (prior_model_digest=None) -> accepted (gen 1)
    r_p1 = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.1",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": None,
            "ir": base_ir,
        }),
    )
    assert r_p1.returncode == 0, r_p1.stderr
    d1 = json.loads(r_p1.stdout)["data"]
    assert d1["generation"] == 1
    digest_1 = d1["model_digest"]

    # 2. Stale snapshot -> rejected (exit 2, stale_snapshot)
    r_stale_snap = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.stale_snap",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": "0000000000000000000000000000dead",
            "prior_model_digest": digest_1,
            "patch": {"actions": base_ir["actions"]},
        }),
    )
    assert r_stale_snap.returncode == 2
    assert json.loads(r_stale_snap.stdout)["data"]["error"] == "stale_snapshot"

    # 3. Stale prior_model_digest -> rejected (exit 2, stale_model_base)
    r_stale_base = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.stale_base",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": "deadbeef" * 8,
            "patch": {"actions": base_ir["actions"]},
        }),
    )
    assert r_stale_base.returncode == 2
    assert json.loads(r_stale_base.stdout)["data"]["error"] == "stale_model_base"

    # 4. Property mutation via patch -> rejected (exit 2, forbidden_patch_fields)
    r_mut_patch = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.mut_patch",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": digest_1,
            "patch": {
                "properties": [
                    {"claim_id": "booking.capacity", "version": 1, "name": "BookingCap", "expr": True}
                ]
            },
        }),
    )
    assert r_mut_patch.returncode == 2
    assert json.loads(r_mut_patch.stdout)["data"]["error"] == "forbidden_patch_fields"

    # 5. Property mutation via full IR changing expr -> rejected (exit 2, property_mutation_forbidden)
    mutated_ir = {
        **base_ir,
        "properties": [
            {"claim_id": "booking.capacity", "version": 1, "name": "BookingCap", "expr": True}
        ],
    }
    r_mut_ir = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.mut_ir",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": digest_1,
            "ir": mutated_ir,
        }),
    )
    assert r_mut_ir.returncode == 2
    assert json.loads(r_mut_ir.stdout)["data"]["error"] == "property_mutation_forbidden"

    # 6. Valid action patch (fixes Hold guard) -> accepted (gen 2, new digest)
    patched_actions = [
        {
            "name": "Hold",
            "binding": "booking.py::hold",
            "guard": ["lt", ["add", "confirmed", "pending"], "capacity"],
            "updates": {"pending": ["add", "pending", 1]},
            "frame": ["confirmed"],
        },
        base_ir["actions"][1],
    ]
    r_patch = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pm.prop.valid_patch",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": digest_1,
            "patch": {"actions": patched_actions},
        }),
    )
    assert r_patch.returncode == 0, r_patch.stderr
    d2 = json.loads(r_patch.stdout)["data"]
    assert d2["generation"] == 2
    assert d2["model_digest"] != digest_1


def test_propose_model_rejects_property_stripping_via_relabelled_claim_id(tmp_path: Path):
    """Adversarial bypass check: op='propose_model' must NOT allow silently dropping a claim's
    stated predicate by relabelling or omitting claim_id inside ir['properties']."""
    repo = _init_git_repo(tmp_path / "prop_bypass_repo", {"booking.py": BOOKING_BUGGY_PY})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    pred = ["le", ["add", "confirmed", "pending"], "capacity"]
    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "pmb.rule.1",
            "claim_id": "booking.capacity",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Pending + confirmed <= capacity",
            "symbols": ["booking.py::hold"],
            "predicate": pred,
            "requests_model": True,
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr
    snap = json.loads(r_rec.stdout)["snapshot"]

    # Hostile IR omits `booking.capacity` from properties and substitutes a trivially-true property!
    stripped_ir = {
        "ir_version": 1,
        "module": "StrippedModel",
        "constants": {"capacity": 1},
        "variables": {"confirmed": [0, 3], "pending": [0, 3]},
        "init": {"confirmed": 0, "pending": 0},
        "actions": [
            {
                "name": "Hold",
                "binding": "booking.py::hold",
                "guard": ["lt", "confirmed", "capacity"],
                "updates": {"pending": ["add", "pending", 1]},
                "frame": ["confirmed"],
            }
        ],
        "search": {"max_successful_actions": 2},
        "properties": [
            {"claim_id": "unrelated.fake", "version": 1, "name": "TrivialPass", "expr": True}
        ],
    }

    r_bypass = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "op": "propose_model",
            "event_id": "pmb.bypass.1",
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "snapshot": snap,
            "prior_model_digest": None,
            "ir": stripped_ir,
        }),
    )
    assert r_bypass.returncode == 2, (
        f"Adversarial property-stripping proposal was accepted! stdout={r_bypass.stdout}"
    )
    assert json.loads(r_bypass.stdout)["data"]["error"] == "property_mutation_forbidden"


# =============================================================================
# 9. Trace Import Edge Cases
# =============================================================================


def test_trace_import_edge_cases(tmp_path: Path):
    """Verify trace import edge cases:
    - partially_ordered=True -> partial
    - guard-false-but-succeeded -> mismatch
    - post-state mismatch -> mismatch
    - multi-entity independent traces (NDJSON) -> fits
    - missing projected field -> partial
    - synthetic=True -> partial (never masquerades as live fit)
    """
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    from omni_memory import gitmeta

    repo = _init_git_repo(tmp_path / "trace_repo", {"booking.py": BOOKING_FIXED_PY})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "trc.rule.1",
            "claim_id": "booking.capacity",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Pending + confirmed <= capacity",
            "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
            "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
            "requests_model": True,
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr

    r_chk = _run_cli(
        repo,
        store_dir,
        ["check", "booking.capacity", "--wait", "--json"],
        global_flags=["--java-path", str(JAVA_BIN), "--tla-jar", str(TLA_JAR)],
    )
    assert r_chk.returncode == 0, r_chk.stderr
    src_digest = gitmeta.file_sha256(repo / "booking.py")
    mapping = {"operations": {"hold": "Hold", "confirm": "Confirm", "release": "Release"}}

    def _import_trace(ev_id: str, extra: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "contract": 1,
            "op": "import_trace",
            "event_id": ev_id,
            "claim_id": "booking.capacity",
            "claim_version": 1,
            "runtime_source_digest": src_digest,
            "mapping": mapping,
            **extra,
        }
        r = _run_cli(repo, store_dir, ["record", "--stdin", "--json"], stdin_text=json.dumps(payload))
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)["data"]

    # 1. partially_ordered=True -> partial
    d_po = _import_trace(
        "trc.po",
        {
            "trace_id": "po-1",
            "partially_ordered": True,
            "events": [
                {"seq": 1, "key": "pA", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
            ],
        },
    )
    assert d_po["verdict"] == "partial"
    assert any(i["reason"] == "partially_ordered_trace_rejected" for i in d_po["issues"])

    # 2. guard-false-but-succeeded -> mismatch (confirm when pending=0, invariant still holds)
    d_gf = _import_trace(
        "trc.gf",
        {
            "trace_id": "gf-1",
            "events": [
                {"seq": 1, "key": "pA", "op": "confirm", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 0}, "outcome": "ok"},
            ],
        },
    )
    assert d_gf["verdict"] == "mismatch"
    assert any(i["reason"] == "guard_false_in_model_but_succeeded_in_trace" for i in d_gf["issues"])

    # 3. post-state mismatch -> mismatch (hold guard true, outcome ok, but pending stayed 0!)
    d_pm = _import_trace(
        "trc.pm",
        {
            "trace_id": "pm-1",
            "events": [
                {"seq": 1, "key": "pA", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 0}, "outcome": "ok"},
            ],
        },
    )
    assert d_pm["verdict"] == "mismatch"
    assert any(i["reason"] == "post_state_mismatch" and i["variable"] == "pending" for i in d_pm["issues"])

    # 4. multi-entity independent traces (interleaved NDJSON string) -> fits
    ndjson_events = "\n".join(
        json.dumps(e)
        for e in [
            {"seq": 1, "key": "pool-A", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
            {"seq": 1, "key": "pool-B", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
            {"seq": 2, "key": "pool-A", "op": "confirm", "before": {"confirmed": 0, "pending": 1}, "after": {"confirmed": 1, "pending": 0}, "outcome": "ok"},
            {"seq": 2, "key": "pool-B", "op": "release", "before": {"confirmed": 0, "pending": 1}, "after": {"confirmed": 0, "pending": 0}, "outcome": "ok"},
        ]
    )
    d_multi = _import_trace("trc.multi", {"trace_id": "multi-1", "events": ndjson_events})
    assert d_multi["verdict"] == "fits"
    assert d_multi["issues"] == []
    assert "2 entit" in d_multi["coverage_note"]

    # 5. missing projected field -> partial
    d_mf = _import_trace(
        "trc.mf",
        {
            "trace_id": "mf-1",
            "events": [
                {"seq": 1, "key": "pA", "op": "hold", "before": {"confirmed": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
            ],
        },
    )
    assert d_mf["verdict"] == "partial"
    assert any(
        i["reason"] == "missing_projected_fields" and "pending" in i.get("fields", [])
        for i in d_mf["issues"]
    )

    # 6. synthetic=True on valid trace -> partial (never masquerades as live fit)
    d_syn = _import_trace(
        "trc.syn",
        {
            "trace_id": "syn-1",
            "synthetic": True,
            "events": [
                {"seq": 1, "key": "pA", "op": "hold", "before": {"confirmed": 0, "pending": 0}, "after": {"confirmed": 0, "pending": 1}, "outcome": "ok"},
            ],
        },
    )
    assert d_syn["verdict"] == "partial"
    assert "synthetic_trace_cannot_establish_live_behavior" in d_syn["warnings"]


# =============================================================================
# 10. Host Adapter Edge Cases
# =============================================================================


def test_host_adapter_malformed_stdin_exits_zero(tmp_path: Path):
    """Malformed, truncated, non-dict, or empty JSON stdin to hook claude / hook codex
    must always exit 0 without crashing the host editor."""
    repo = _init_git_repo(tmp_path / "hook_repo", {"app.py": "def f(): return 1\n"})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    hostile_inputs = [
        "{not valid json!!!",
        '{"tool_name": "Edit", "tool_input": ',
        "[1, 2, 3]",
        '"just a string"',
        "",
        "\x00\xff\xfe",
    ]
    for host in ("claude", "codex"):
        for ev in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            for raw in hostile_inputs:
                r = _run_cli(repo, store_dir, ["hook", host, ev], stdin_text=raw)
                assert r.returncode == 0, f"hook {host} {ev} crashed on {raw!r}: {r.stderr}"
                assert "Traceback" not in r.stderr


def test_host_adapter_malformed_existing_settings_refuses_overwrite(tmp_path: Path):
    """Malformed or non-object existing .claude/settings.local.json (and .codex/hooks.json)
    must refuse overwrite cleanly with exit code 2 while preserving original bytes."""
    repo = _init_git_repo(tmp_path / "mal_ad_repo", {"app.py": "def f(): return 1\n"})
    store_dir = tmp_path / "store"

    # Malformed .claude/settings.local.json
    claude_cfg = repo / ".claude" / "settings.local.json"
    claude_cfg.parent.mkdir(parents=True)
    bad_raw = "{ broken: json, no quotes }"
    claude_cfg.write_text(bad_raw, encoding="utf-8")

    r1 = _run_cli(repo, store_dir, ["init", "--host", "claude", "--json"])
    assert r1.returncode == 2
    assert "Refusing to overwrite malformed JSON" in r1.stderr
    assert claude_cfg.read_text(encoding="utf-8") == bad_raw

    # Non-object JSON array in .claude/settings.local.json
    arr_raw = "[1, 2, 3]\n"
    claude_cfg.write_text(arr_raw, encoding="utf-8")
    r2 = _run_cli(repo, store_dir, ["init", "--host", "claude", "--json"])
    assert r2.returncode == 2
    assert "Refusing to overwrite non-object JSON" in r2.stderr
    assert claude_cfg.read_text(encoding="utf-8") == arr_raw

    # Malformed .codex/hooks.json
    codex_cfg = repo / ".codex" / "hooks.json"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text(bad_raw, encoding="utf-8")
    r3 = _run_cli(repo, store_dir, ["init", "--host", "codex", "--json"])
    assert r3.returncode == 2
    assert "Refusing to overwrite malformed JSON" in r3.stderr
    assert codex_cfg.read_text(encoding="utf-8") == bad_raw


def test_host_adapter_bash_ambiguous_shell_triggers_dirty_invalidation(tmp_path: Path):
    """Claude PostToolUse with tool_name='Bash' (no explicit file_path) must detect
    working-tree changes and immediately withdraw stale published evidence."""
    assert JAVA_BIN.is_file() and TLA_JAR.is_file()
    repo = _init_git_repo(tmp_path / "bash_inv_repo", {"booking.py": BOOKING_FIXED_PY})
    store_dir = tmp_path / "store"
    assert _run_cli(repo, store_dir, ["init", "--json"]).returncode == 0

    r_rec = _run_cli(
        repo,
        store_dir,
        ["record", "--stdin", "--direct-user", "--json"],
        stdin_text=json.dumps({
            "contract": 1,
            "event_id": "bi.rule.1",
            "claim_id": "booking.capacity",
            "expected_version": 0,
            "kind": "rule",
            "wording": "Pending + confirmed <= capacity",
            "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
            "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
            "requests_model": True,
        }),
    )
    assert r_rec.returncode == 0, r_rec.stderr

    r_chk = _run_cli(
        repo,
        store_dir,
        ["check", "booking.capacity", "--wait", "--json"],
        global_flags=["--java-path", str(JAVA_BIN), "--tla-jar", str(TLA_JAR)],
    )
    assert r_chk.returncode == 0, r_chk.stderr

    # Verify target has a published green result before Bash edit
    db_path = _db_path_for(repo, store_dir)
    conn = sqlite3.connect(str(db_path))
    pub_before = conn.execute(
        "SELECT published FROM target WHERE claim_id = 'booking.capacity' AND stage = 'model'"
    ).fetchone()[0]
    conn.close()
    assert pub_before is not None

    # Simulate an opaque Bash command modifying booking.py to introduce the guard bug
    (repo / "booking.py").write_text(BOOKING_BUGGY_PY, encoding="utf-8")

    # Fire Claude PostToolUse with Bash (no file_path!)
    hook_payload = {
        "hook_event_name": "PostToolUse",
        "session_id": "sess-bash-1",
        "tool_name": "Bash",
        "tool_input": {"command": "python3 -c 'update()'"},
    }
    r_hook = _run_cli(
        repo,
        store_dir,
        ["hook", "claude", "PostToolUse"],
        stdin_text=json.dumps(hook_payload),
    )
    assert r_hook.returncode == 0, r_hook.stderr
    hook_data = json.loads(r_hook.stdout)["data"]
    assert hook_data["action"] == "invalidated"
    assert "booking.py" in hook_data["touched_paths"]
    assert "booking.capacity@1" in hook_data["invalidation"]["invalidated_claims"]

    # Confirm stale published evidence was immediately withdrawn!
    conn = sqlite3.connect(str(db_path))
    pub_after = conn.execute(
        "SELECT published FROM target WHERE claim_id = 'booking.capacity' AND stage = 'model'"
    ).fetchone()[0]
    conn.close()
    assert pub_after is None


def test_host_adapter_init_claude_skips_duplicate_when_plugin_exists(tmp_path: Path):
    """init --host claude must skip creating .claude/settings.local.json when
    .claude-plugin/plugin.json and hooks/hooks.json already wire Omni-Memory."""
    repo = _init_git_repo(
        tmp_path / "plugin_repo",
        {
            "app.py": "def f(): return 1\n",
            ".claude-plugin/plugin.json": json.dumps({"name": "omni-memory", "version": "2.0.0"}),
            "hooks/hooks.json": json.dumps({
                "hooks": {
                    "PreToolUse": [
                        {"hooks": [{"type": "command", "command": "omni-memory hook claude PreToolUse"}]}
                    ]
                }
            }),
        },
    )
    store_dir = tmp_path / "store"

    r = _run_cli(repo, store_dir, ["init", "--host", "claude", "--json"])
    assert r.returncode == 0, r.stderr
    ad = json.loads(r.stdout)["data"]["adapter"]
    assert ad["action"] == "skipped_duplicate"
    assert ad["mode"] == "plugin_route_active"
    assert not (repo / ".claude" / "settings.local.json").exists()
