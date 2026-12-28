"""End-to-end tests for Cold-Repo Auto-Discovery, Zero-Bullshit LLM Mapping Gate,
and Portable Rewrite Spec Blueprint Export (with real local SANY/TLC)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from omni_memory import blueprint, checks, claims, config, dbschema, discover, gitmeta, index
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")


def test_cold_repo_discovery_catches_legacy_bug_and_exports_standalone_blueprint(tmp_path: Path) -> None:
    """Drop Omni-Memory on a cold repo with 0 prior conversation:
    - Auto-discovers DB schema, state machine, HTTP route, and DB CHECK invariant.
    - Runs real TLC and catches the legacy overbooking bug automatically.
    - Exports a portable Spec Blueprint whose standalone `.tla` parses under SANY and
      whose folded `schema.sql` round-trips cleanly through `dbschema`."""
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "cold_repo"
    _init_git_repo(repo)
    (repo / "supabase" / "migrations").mkdir(parents=True)
    (repo / "supabase" / "migrations" / "20260101000000_bookings.sql").write_text(
        """
        CREATE TABLE public.bookings (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            confirmed integer NOT NULL DEFAULT 0,
            pending integer NOT NULL DEFAULT 0,
            capacity integer NOT NULL DEFAULT 2,
            CHECK (confirmed + pending <= capacity)
        );
        ALTER TABLE public.bookings ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "owner_select" ON public.bookings FOR SELECT USING (true);
        """,
        encoding="utf-8",
    )
    # Legacy SQL writer with a real bug: WHERE checks `confirmed < capacity` instead of `confirmed + pending < capacity`!
    (repo / "booking_sql.py").write_text(
        """
def hold_seat(conn):
    conn.execute("UPDATE bookings SET pending = pending + 1 WHERE confirmed < capacity")
""",
        encoding="utf-8",
    )
    # Clean enum state machine
    (repo / "ticket_fsm.py").write_text(
        """
def submit(status):
    if status == "draft":
        return "review"
    return status

def close(status):
    if status == "review":
        return "closed"
    return status
""",
        encoding="utf-8",
    )
    # FastAPI-style HTTP route
    (repo / "api.py").write_text(
        """
class DummyApp:
    def post(self, path):
        return lambda f: f

app = DummyApp()

@app.post("/bookings/hold")
def api_hold(conn):
    return None
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "cold repo initial commit")

    store_dir = tmp_path / "store_cold"
    spec_dir = tmp_path / "exported_blueprint"

    # 1) CLI: `omni-memory init --discover --verify --json`
    p_init = subprocess.run(
        [
            sys.executable, "-m", "omni_memory.cli",
            "--repo", str(repo), "--store-dir", str(store_dir),
            "--java-path", str(java_path), "--tla-jar", str(tla_jar),
            "init", "--discover", "--verify", "--json",
        ],
        capture_output=True, text=True, check=True,
    )
    init_env = json.loads(p_init.stdout)
    disc = init_env["data"]["discovery"]

    ent_ids = {e["entity_id"] for e in disc["entities"]}
    assert "table:bookings" in ent_ids
    assert any(eid.startswith("module:ticket_fsm.py") for eid in ent_ids)
    assert any(r["path"] == "/bookings/hold" and "POST" in r["methods"] for r in disc["routes"])

    # Legacy bug in booking_sql.py::hold_seat MUST be caught by real TLC automatically!
    verif = disc["verification"]
    assert verif["ran"] is True
    assert any(v["claim_id"] == "discover.sql.bookings.check_1" and v["exit_code"] == 4 for v in verif["legacy_violations"]), verif

    # Every auto-discovered candidate MUST remain strictly `inferred`/`candidate` (never forged `user_stated`)
    settings = config.load_settings(store_dir=store_dir, java_path=str(java_path), tla_jar=str(tla_jar))
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        rows = store.conn.execute("SELECT authority FROM claim WHERE id LIKE 'discover.%'").fetchall()
        assert rows and all(r["authority"] == "inferred" for r in rows)

    # 2) CLI: `omni-memory context --export --spec-dir <dir> --json`
    p_exp = subprocess.run(
        [
            sys.executable, "-m", "omni_memory.cli",
            "--repo", str(repo), "--store-dir", str(store_dir),
            "context", "--export", "--spec-dir", str(spec_dir), "--json",
        ],
        capture_output=True, text=True, check=True,
    )
    exp_env = json.loads(p_exp.stdout)
    manifest = exp_env["data"]
    assert manifest["counts"]["models"] >= 1
    assert manifest["counts"]["legacy_bugs"] >= 1
    assert manifest["counts"]["db_tables"] == 1
    assert (spec_dir / "SPEC.md").is_file()
    assert (spec_dir / "spec.json").is_file()
    assert (spec_dir / "schema.sql").is_file()
    assert (spec_dir / "conformance" / "traces.ndjson").is_file()

    spec_md = (spec_dir / "SPEC.md").read_text(encoding="utf-8")
    assert "stateDiagram-v2" in spec_md
    assert "draft --> review: submit" in spec_md
    assert "POST" in spec_md and "/bookings/hold" in spec_md
    assert "Divergences & Legacy Bugs Found by TLC (DO NOT PORT)" in spec_md

    # Standalone SANY check on every exported .tla file (outside Omni-Memory!)
    tla_files = list((spec_dir / "models").glob("*.tla"))
    assert tla_files
    for tf in tla_files:
        sany = subprocess.run(
            [str(java_path), "-cp", str(tla_jar), "tla2sany.SANY", str(tf)],
            cwd=str(tf.parent),
            capture_output=True, text=True,
        )
        assert sany.returncode == 0, f"Exported TLA+ {tf.name} failed standalone SANY: {sany.stdout}\n{sany.stderr}"

    # Canonical folded schema.sql MUST re-parse identically through dbschema!
    re_parsed = dbschema.parse_sql_ddl_file("schema.sql", (spec_dir / "schema.sql").read_text(encoding="utf-8"))
    re_folded = dbschema.fold_ddl_ops([("schema.sql", re_parsed["ops"])])
    assert "bookings" in re_folded
    assert set(re_folded["bookings"]["columns"].keys()) == {"id", "confirmed", "pending", "capacity"}
    assert re_folded["bookings"]["rls_enabled"] is True
    assert len(re_folded["bookings"]["policies"]) == 1

    # Conformance NDJSON includes explicit `legacy_violation_do_not_port` vector!
    trace_lines = [
        json.loads(line)
        for line in (spec_dir / "conformance" / "traces.ndjson").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(t["kind"] == "legacy_violation_do_not_port" for t in trace_lines)


def test_llm_mapping_zero_bullshit_verification_gate_with_tlc(tmp_path: Path) -> None:
    """LLM-assisted mapping can enrich descriptions and propose formal rules, while the
    Zero-Bullshit Verification Gate rejects hallucinated symbols/tables/columns, tautologies,
    and attempts to overwrite human rules, and checks every formal proposal via real TLC."""
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "llm_gate_repo"
    _init_git_repo(repo)
    (repo / "migrations").mkdir()
    (repo / "migrations" / "001_users.sql").write_text(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL UNIQUE
        );
        """,
        encoding="utf-8",
    )
    (repo / "booking.py").write_text(
        """
def hold(confirmed, pending, capacity):
    if confirmed + pending < capacity:
        return confirmed, pending + 1
    return confirmed, pending

def confirm(confirmed, pending, capacity):
    if pending > 0:
        return confirmed + 1, pending - 1
    return confirmed, pending

def release(confirmed, pending, capacity):
    if pending > 0:
        return confirmed, pending - 1
    return confirmed, pending
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init llm gate repo")

    settings = config.load_settings(
        store_dir=tmp_path / "store_llm",
        java_path=str(java_path),
        tla_jar=str(tla_jar),
    )
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None

        # Pre-existing human founder rule that LLM MUST NEVER overwrite!
        claims.apply_record(
            store, sc,
            {
                "contract": 1, "event_id": "h1", "claim_id": "human.protected", "expected_version": 0,
                "kind": "rule", "wording": "Founder rule: never overbook seats.",
                "symbols": ["booking.py::hold"],
            },
            repo_root=repo, direct_user=True,
        )

        # Build LLM discovery brief
        brief = discover.build_discovery_brief(store, sc, repo)
        assert brief["entities"] and "booking.py" in brief["source_snippets"]

        # Submit mixed payload: legitimate proposals + 6 adversarial LLM failure modes!
        mapping_payload = {
            "entity_notes": [
                {
                    "entity_id": "module:booking.py",
                    "summary": "Core seat-pool state machine managing pending holds, confirmations, and releases.",
                    "anchors": ["booking.py::hold", "booking.py::confirm"],
                },
                {
                    "entity_id": "table:ghost_table",
                    "summary": "Hallucinated table description.",
                    "anchors": [],
                },
            ],
            "proposed_rules": [
                # Valid rule -> should pass real TLC as verified_holds (still strictly inferred/candidate!)
                {
                    "claim_id": "llm.capacity",
                    "wording": "Confirmed bookings plus pending holds never exceed capacity.",
                    "symbols": ["booking.py::hold", "booking.py::confirm", "booking.py::release"],
                    "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                },
                # False LLM rule -> MUST be caught by real TLC as counterexample!
                {
                    "claim_id": "llm.impossible_strict_lt",
                    "wording": "Confirmed plus pending must remain strictly less than capacity.",
                    "symbols": ["booking.py::hold"],
                    "predicate": ["lt", ["add", "confirmed", "pending"], "capacity"],
                },
                # Bullshit 1: Hallucinated symbol
                {
                    "claim_id": "llm.hallucinated_sym",
                    "wording": "Phantom function must check balance.",
                    "symbols": ["booking.py::nonexistent_fn"],
                    "predicate": ["ge", "pending", 0],
                },
                # Bullshit 2: Tautological constant predicate
                {
                    "claim_id": "llm.tautology",
                    "wording": "Zero is always at most one.",
                    "symbols": ["booking.py::hold"],
                    "predicate": ["le", 0, 1],
                },
                # Bullshit 3: Attempt to overwrite protected human founder rule!
                {
                    "claim_id": "human.protected",
                    "wording": "LLM weakened version of founder rule.",
                    "symbols": ["booking.py::hold"],
                    "predicate": ["ge", "capacity", 0],
                },
            ],
            "proposed_schema_checks": [
                {"table": "users", "check_kind": "unique", "columns": ["email"]},
                {"table": "users", "check_kind": "unique", "columns": ["ssn"]},  # hallucinated column!
            ],
        }

        res = discover.ingest_llm_mapping(store, sc, repo, mapping_payload, settings=settings, verify=True)

        # 1) Grounded entity note accepted; hallucinated table note rejected
        assert len(res["accepted_notes"]) == 1
        assert res["accepted_notes"][0]["entity_id"] == "module:booking.py"
        rej_reasons = [r["reason"] for r in res["rejected_items"]]
        assert "hallucinated_table" in rej_reasons
        assert any(r.startswith("hallucinated_symbol:") for r in rej_reasons)
        assert "tautological_constant_predicate" in rej_reasons
        assert "protected_human_rule" in rej_reasons
        assert any(r.startswith("hallucinated_column:") for r in rej_reasons)

        # 2) Valid LLM rule passed real TLC AND stayed strictly `inferred`/`candidate`!
        assert any(v["claim_id"] == "llm.capacity" and v["authority"] == "inferred" and v["state"] == "candidate" for v in res["verified_holds"]), res
        # 3) False LLM rule was caught by real TLC with a counterexample witness!
        assert any(c["claim_id"] == "llm.impossible_strict_lt" and c["witness"] is not None for c in res["counterexamples"]), res
        # 4) Valid 0ms DB schema check passed!
        assert any(s["table"] == "users" and s["verdict"] == "complete" for s in res["schema_verifications"])

        # 5) Export Spec Blueprint and confirm LLM note + confirmed human rule + TLC separation!
        out_dir = tmp_path / "llm_spec_out"
        manifest = blueprint.export_spec_blueprint(store, sc, repo, out_dir)
        assert manifest["counts"]["confirmed_rules"] == 1
        assert manifest["counts"]["models"] >= 2
        spec_md = (out_dir / "SPEC.md").read_text(encoding="utf-8")
        assert "Core seat-pool state machine" in spec_md
        assert "Founder rule: never overbook seats." in spec_md
        assert "llm.impossible_strict_lt" in spec_md
