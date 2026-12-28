"""Comprehensive tests for SQLite, PostgreSQL, and Supabase DB Schema layer (dbschema.py)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from omni_memory import adapter, claims, config, context, dbschema, gitmeta, index, model, worker
from omni_memory.store import V2Store, store_path_for_repo
from tests._toolchain import require_tlc_toolchain


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")


def test_sqlite_migrations_folding_drift_and_instant_schema_verification(tmp_path: Path) -> None:
    """SQLite chronological migrations fold cleanly, detect Python column/NOT-NULL drift,
    and answer instant 0ms schema-claim queries (including partial unique index honesty)."""
    repo = tmp_path / "sqlite_repo"
    _init_git_repo(repo)
    (repo / "migrations").mkdir()
    (repo / "migrations" / "001_init.sql").write_text(
        """
        -- Initial SQLite schema
        CREATE TABLE bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            confirmed INTEGER NOT NULL DEFAULT 0,
            pending INTEGER NOT NULL DEFAULT 0,
            capacity INTEGER NOT NULL DEFAULT 2,
            email TEXT NOT NULL,
            CHECK (confirmed + pending <= capacity)
        );
        """,
        encoding="utf-8",
    )
    (repo / "migrations" / "002_alter.sql").write_text(
        """
        ALTER TABLE bookings ADD COLUMN org_id INTEGER NOT NULL;
        CREATE UNIQUE INDEX idx_bookings_email ON bookings (email);
        CREATE UNIQUE INDEX idx_active_org ON bookings (org_id) WHERE pending > 0;
        CREATE TABLE seat_pools (
            id INTEGER PRIMARY KEY,
            pending INTEGER NOT NULL DEFAULT 0,
            capacity INTEGER NOT NULL DEFAULT 2
        );
        """,
        encoding="utf-8",
    )
    (repo / "repo_code.py").write_text(
        """
def bad_typo_update(conn):
    conn.execute("UPDATE seat_pools SET pendng = pendng + 1 WHERE pending < capacity")

def bad_insert_missing_not_null(conn):
    conn.execute("INSERT INTO bookings (email) VALUES ('a@b.com')")
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init sqlite migrations")

    settings = config.load_settings(store_dir=tmp_path / "store")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        idx_res = index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None
        # Pure-DDL migrations keep the scope `current` (authoritative schema)
        assert sc.index_state == "current", idx_res

        # Verify folded effective schema on field:sql.bookings + column nodes
        schemas = dbschema.load_scope_schemas(store, sc.id)
        assert "bookings" in schemas
        b_sch = schemas["bookings"]
        assert set(b_sch["columns"].keys()) == {"id", "confirmed", "pending", "capacity", "email", "org_id"}
        assert b_sch["columns"]["capacity"]["default_value"] == 2
        assert b_sch["columns"]["org_id"]["not_null"] is True
        assert b_sch["columns"]["org_id"]["auto_populated"] is False
        assert b_sch["defined_in"] == ["migrations/001_init.sql", "migrations/002_alter.sql"]
        assert store.get_node(sc.id, "field:sql.bookings.org_id") is not None

        # Instant 0ms schema-query verification (Section 4.4)
        v_email = dbschema.verify_schema_claim(store, sc.id, table="bookings", check_kind="unique", columns=["email"])
        assert v_email["verdict"] == "complete", v_email

        v_partial = dbschema.verify_schema_claim(store, sc.id, table="bookings", check_kind="unique", columns=["org_id"])
        assert v_partial["verdict"] == "partial", v_partial

        v_non_uq = dbschema.verify_schema_claim(store, sc.id, table="bookings", check_kind="unique", columns=["pending"])
        assert v_non_uq["verdict"] == "counterexample", v_non_uq

        v_nn = dbschema.verify_schema_claim(store, sc.id, table="bookings", check_kind="not_null", columns=["confirmed", "org_id"])
        assert v_nn["verdict"] == "complete", v_nn

        v_chk = dbschema.verify_schema_claim(store, sc.id, table="bookings", check_kind="check", expr_contains="confirmed+pending<=capacity")
        assert v_chk["verdict"] == "complete", v_chk

        # Drift detection catches BOTH unknown column write AND missing NOT NULL on INSERT!
        ctx = context.query_context(store, sc, repo_root=repo, file_path="repo_code.py")
        assert ctx.get("db_schema"), ctx
        assert ctx["db_schema"][0]["table"] == "bookings"
        drift_kinds = {d["kind"] for d in (ctx.get("schema_drift") or [])}
        assert "unknown_column_write" in drift_kinds, ctx.get("schema_drift")
        assert "missing_not_null_column" in drift_kinds, ctx.get("schema_drift")
        assert any("schema_drift:unknown_column_write:seat_pools" in g for g in ctx["gaps"])
        assert any("schema_drift:missing_not_null_column:bookings" in g for g in ctx["gaps"])

        # Model synthesis MUST reject the typo column `pendng` soundly!
        claims.apply_record(
            store, sc,
            {
                "contract": 1, "event_id": "e1", "claim_id": "b.cap", "expected_version": 0,
                "kind": "rule", "wording": "pending <= capacity",
                "predicate": ["le", "pending", "capacity"],
                "symbols": ["repo_code.py::bad_typo_update"],
            },
            repo_root=repo, direct_user=True,
        )
        with pytest.raises(model.IRValidationError) as exc_info:
            model.synthesize_ir_for_claim(store, sc, "b.cap", 1, repo_root=repo)
        assert exc_info.value.code == "unknown_sql_column"


def test_postgres_supabase_rls_policies_fk_cascade_triggers_and_pretooluse(tmp_path: Path) -> None:
    """Postgres/Supabase migrations parse `public.` schemas, `auth.users` FKs with ON DELETE CASCADE,
    RLS enablement (catching 0-policy lockout), CREATE POLICY, and dollar-quoted triggers."""
    repo = tmp_path / "supa_repo"
    _init_git_repo(repo)
    mig_dir = repo / "supabase" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "20260101000000_orders.sql").write_text(
        """
        CREATE TABLE public.orders (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
            amount integer NOT NULL DEFAULT 0 CHECK (amount >= 0),
            status text NOT NULL DEFAULT 'open'::text
        );
        ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
        """,
        encoding="utf-8",
    )
    (repo / "orders_repo.py").write_text(
        """
def add_order_amount(conn):
    conn.execute("UPDATE orders SET amount = amount + 1 WHERE amount < 100")
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init supabase orders")

    settings = config.load_settings(store_dir=tmp_path / "store_supa")
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None and sc.index_state == "current"

        # Record a rule on orders_repo.py
        claims.apply_record(
            store, sc,
            {
                "contract": 1, "event_id": "s1", "claim_id": "orders.nonneg", "expected_version": 0,
                "kind": "rule", "wording": "Order amount must never go negative.",
                "symbols": ["orders_repo.py::add_order_amount"],
            },
            repo_root=repo, direct_user=True,
        )

        # 1) RLS enabled with 0 policies is surfaced as a Supabase drift hazard, AND FK cascade emits unresolved_writer!
        ctx1 = context.query_context(store, sc, repo_root=repo, file_path="orders_repo.py")
        assert any(d["kind"] == "rls_enabled_without_policies" for d in (ctx1.get("schema_drift") or []))
        assert any("unresolved_writer:field:sql.auth.users->field:sql.orders" in g for g in ctx1["gaps"])
        assert dbschema.verify_schema_claim(store, sc.id, table="orders", check_kind="rls")["verdict"] == "counterexample"
        fk_v = dbschema.verify_schema_claim(store, sc.id, table="orders", check_kind="foreign_key", columns=["user_id"], ref_table="auth.users")
        assert fk_v["verdict"] == "complete" and fk_v["on_delete"] == "cascade"

        # 2) Querying context on the migration file itself surfaces the bound Python rule!
        ctx_mig = context.query_context(store, sc, repo_root=repo, file_path="supabase/migrations/20260101000000_orders.sql")
        assert any(it["claim_id"] == "orders.nonneg" for it in ctx_mig["items"])
        assert any(s["table"] == "orders" for s in (ctx_mig.get("db_schema") or []))

        # 3) Add RLS policies + dollar-quoted PLpgSQL function & trigger in second migration
        (mig_dir / "20260102000000_policies_and_trigger.sql").write_text(
            """
            CREATE POLICY "users_read_own_orders" ON public.orders
                FOR SELECT TO authenticated
                USING (auth.uid() = user_id);
            CREATE POLICY "users_update_own_orders" ON public.orders
                FOR UPDATE TO authenticated
                USING (auth.uid() = user_id)
                WITH CHECK (amount >= 0);

            CREATE OR REPLACE FUNCTION public.audit_orders()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO audit_log(order_id) VALUES (NEW.id);
                RETURN NEW;
            END;
            $$;

            CREATE TRIGGER trg_audit_orders
                AFTER INSERT OR UPDATE ON public.orders
                FOR EACH ROW EXECUTE FUNCTION public.audit_orders();
            """,
            encoding="utf-8",
        )
        worker.reconcile_scope_freshness(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None

        # RLS SELECT & UPDATE now pass, DELETE still fails (no DELETE policy!)
        assert dbschema.verify_schema_claim(store, sc.id, table="orders", check_kind="rls", policy_command="select")["verdict"] == "complete"
        assert dbschema.verify_schema_claim(store, sc.id, table="orders", check_kind="rls", policy_command="update")["verdict"] == "complete"
        assert dbschema.verify_schema_claim(store, sc.id, table="orders", check_kind="rls", policy_command="delete")["verdict"] == "counterexample"

        # rls_enabled_without_policies warning is gone; trigger is surfaced on PreToolUse hook!
        ctx2 = context.query_context(store, sc, repo_root=repo, file_path="orders_repo.py")
        assert not any(d["kind"] == "rls_enabled_without_policies" for d in (ctx2.get("schema_drift") or []))
        assert any("trg_audit_orders" in t for t in (ctx2["db_schema"][0].get("triggers") or []))

        proc = subprocess.run(
            [
                sys.executable, "-m", "omni_memory.cli",
                "--repo", str(repo), "--store-dir", str(tmp_path / "store_supa"),
                "hook", "claude", "PreToolUse",
            ],
            input=json.dumps({
                "session_id": "supa-s1",
                "tool_name": "Edit",
                "tool_input": {"file_path": "orders_repo.py"},
            }),
            capture_output=True, text=True, check=True,
        )
        env = json.loads(proc.stdout)
        add_ctx = env["hookSpecificOutput"]["additionalContext"]
        assert "DB schema [orders]:" in add_ctx
        assert "CHECK=(amount >= 0)" in add_ctx
        assert "RLS=enabled (2 policies)" in add_ctx
        assert "trg_audit_orders" in add_ctx


def test_db_schema_defaults_triggers_and_dml_soundness_with_tlc(tmp_path: Path) -> None:
    """Real TLC test: DDL DEFAULTs populate model constants/init, adding a DB trigger withdraws
    passing assurance & blocks complete verdict, dropping the trigger restores assurance,
    and raw SQL DML still marks partial & blocks complete assurance."""
    java_path, tla_jar = require_tlc_toolchain()
    repo = tmp_path / "tlc_schema_repo"
    _init_git_repo(repo)
    (repo / "migrations").mkdir()
    (repo / "migrations" / "001_pool.sql").write_text(
        """
        CREATE TABLE pool (
            id INTEGER PRIMARY KEY,
            pending INTEGER NOT NULL DEFAULT 0,
            capacity INTEGER NOT NULL DEFAULT 3,
            CHECK (pending <= capacity)
        );
        """,
        encoding="utf-8",
    )
    (repo / "pool_repo.py").write_text(
        """
def hold(conn):
    conn.execute("UPDATE pool SET pending = pending + 1 WHERE pending < capacity")
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init pool with ddl")

    settings = config.load_settings(
        store_dir=tmp_path / "store_tlc",
        java_path=str(java_path),
        tla_jar=str(tla_jar),
    )
    db, rid = store_path_for_repo(repo, settings)
    with V2Store(db, repo_root=repo, repo_id=rid) as store:
        sc = store.ensure_scope(repo, gitmeta.current_ref(repo), gitmeta.snapshot_token(repo))
        index.index_repository(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None and sc.index_state == "current"

        claims.apply_record(
            store, sc,
            {
                "contract": 1, "event_id": "p1", "claim_id": "pool.cap", "expected_version": 0,
                "kind": "rule", "wording": "pending <= capacity",
                "predicate": ["le", "pending", "capacity"],
                "symbols": ["pool_repo.py::hold"],
                "requests_model": True,
            },
            repo_root=repo, direct_user=True,
        )

        # 1) IR picks up capacity=3 and pending=0 from DDL DEFAULTs and passes real TLC!
        ir = model.synthesize_ir_for_claim(store, sc, "pool.cap", 1, repo_root=repo)
        assert ir["constants"]["capacity"] == 3
        assert ir["init"]["pending"] == 0
        assert any("DB CHECK on pool" in a for a in ir["assumptions"])

        chk1 = worker.run_check_command(store, sc, repo, settings, claim_id="pool.cap", wait=True)
        assert chk1["exit_code"] == 0 and chk1["status"] == "complete", chk1

        # 2) Adding a SQLite trigger that mutates `pool` MUST withdraw assurance & block complete!
        (repo / "migrations" / "002_trigger.sql").write_text(
            """
            CREATE TRIGGER trg_bump_pending
            AFTER UPDATE ON pool
            BEGIN
                UPDATE pool SET pending = pending + 2;
            END;
            """,
            encoding="utf-8",
        )
        worker.reconcile_scope_freshness(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None

        ctx_after_trig = context.query_context(store, sc, repo_root=repo, file_path="pool_repo.py")
        assert ctx_after_trig["items"][0]["establishes_impl_behavior"] is False
        assert any("unresolved_writer" in g for g in ctx_after_trig["gaps"])

        chk2 = worker.run_check_command(store, sc, repo, settings, claim_id="pool.cap", wait=True)
        assert chk2["exit_code"] == 3, chk2

        # 3) Dropping the trigger cleanly restores full coverage & verification!
        (repo / "migrations" / "003_drop_trigger.sql").write_text(
            "DROP TRIGGER IF EXISTS trg_bump_pending ON pool;\n",
            encoding="utf-8",
        )
        worker.reconcile_scope_freshness(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None and sc.index_state == "current"

        chk3 = worker.run_check_command(store, sc, repo, settings, claim_id="pool.cap", wait=True)
        assert chk3["exit_code"] == 0 and chk3["status"] == "complete", chk3

        # 4) Raw DML `.sql` migration STILL marks `partial` and blocks complete assurance!
        (repo / "migrations" / "004_backfill.sql").write_text(
            "UPDATE pool SET pending = 99;\n",
            encoding="utf-8",
        )
        worker.reconcile_scope_freshness(store, sc, repo)
        sc = store.get_scope(sc.id)
        assert sc is not None and sc.index_state == "partial"
        chk4 = worker.run_check_command(store, sc, repo, settings, claim_id="pool.cap", wait=True)
        assert chk4["exit_code"] == 3, chk4
