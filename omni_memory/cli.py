"""Omni-Memory V2 CLI — four public commands plus private hook dispatcher.

Public surface (Section 2.2):
  omni-memory init [--import-v1 PATH] [--import-specular DIR] [--host claude|codex] [--remove] [--dry-run] [--json]
  omni-memory context [--file PATH] [--symbol QUALIFIED] [--query TEXT] [--receipt ID] [--cursor ID] [--claim ID] [--export] [--json]
  omni-memory record --stdin [--direct-user] [--json]
  omni-memory check [CLAIM_ID] [--status] [--wait] [--json]

Private surface:
  omni-memory hook <claude|codex|legacy> [event]

Exit codes:
  0 — successful handling
  2 — malformed input, retired V1 command, or version/idempotency conflict
  3 — unavailable or incomplete requested checks
  4 — confirmed checker counterexample in a waited job

Modules are imported lazily per subcommand to keep warm CLI latency <100ms p95 (H09).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Optional

from . import CONTRACT_VERSION, __version__, config, gitmeta
from .store import Scope, V2Store, store_path_for_repo


PUBLIC_COMMANDS = frozenset({"init", "context", "record", "check", "hook"})

RETIRED_V1_COMMANDS: dict[str, str] = {
    "bind": "Use `omni-memory init --host claude|codex --dry-run` (or omit `--dry-run` to install).",
    "install": "Use `omni-memory init --host claude|codex`.",
    "uninstall": "Use `omni-memory init --host claude|codex --remove`.",
    "inject": "Use `omni-memory context --file PATH --query TASK --json`.",
    "recall": "Use `omni-memory context --query TEXT --json`.",
    "remember": "Use `omni-memory record --stdin` with a V2 contract-1 JSON payload.",
    "doctor": "Use `omni-memory check --status --json`.",
    "status": "Use `omni-memory check --status --json`.",
    "ui": "The V1 HTTP dashboard was removed in V2. Use `omni-memory context` and `omni-memory check --status --json`.",
    "serve": "The V1 HTTP server was removed in V2.",
    "systemmap": "V1 HTML systemmap generation was removed in V2.",
    "healthmap": "V1 healthmap visualization was removed in V2.",
    "gain": "V1 estimated token savings were removed in V2. Actual telemetry is in `omni-memory check --status --json`.",
    "build": "V1 full-repo doc/snapshot build was removed in V2. Use `omni-memory init`.",
    "capture": "V1 transcript extraction was removed in V2. Use `omni-memory record --stdin`.",
    "used": "V1 citation tracking was removed in V2. Revalidate with `omni-memory context --receipt TOKEN --json`.",
    "forget": "Use `omni-memory record --stdin` with `\"op\": \"retire\"`.",
    "lock": "Protected claims are preserved across V1 migration; manage versions via `omni-memory record --stdin`.",
    "gc": "V1 autonomous eviction was removed in V2.",
    "flush": "Destructive store flush was removed in V2.",
    "share": "V1 automatic team shard sharing was removed in V2.",
    "sync": "V1 automatic team shard sync was removed in V2.",
    "snapshot": "Use `omni-memory context --export --json`.",
    "branches": "Use `omni-memory check --status --json`.",
    "config": "Configure V2 via CLI flags, environment variables, or user-owned settings.json.",
    "on": "V2 has no global toggle; uninstall host hooks via `omni-memory init --host HOST --remove`.",
    "off": "V2 has no global toggle; uninstall host hooks via `omni-memory init --host HOST --remove`.",
}


def _envelope(
    *,
    snapshot: str,
    coverage: dict[str, Any],
    warnings: list[str],
    data: Any,
) -> dict[str, Any]:
    return {
        "contract": CONTRACT_VERSION,
        "snapshot": snapshot,
        "coverage": coverage,
        "warnings": warnings,
        "data": data,
    }


def _emit_json(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def _open_repo_context(
    args: argparse.Namespace,
    *,
    fast_focus_paths: Optional[list[str]] = None,
) -> tuple[Path, config.Settings, V2Store, Scope]:
    info = gitmeta.probe_repo(Path(args.repo).resolve() if getattr(args, "repo", None) else Path.cwd())
    root = info.worktree
    settings = config.load_settings(
        store_dir=getattr(args, "store_dir", None),
        tla_jar=getattr(args, "tla_jar", None),
        java_path=getattr(args, "java_path", None),
        max_heap_mb=getattr(args, "max_heap_mb", None),
        worker_job_seconds=getattr(args, "worker_seconds", None),
        repo_hour_seconds=getattr(args, "repo_hour_seconds", None),
        context_chars=getattr(args, "context_chars", None),
    )
    if settings.store_dir is not None:
        base = settings.store_dir
        db_path = base if base.suffix == ".db" else (base / "repos" / info.repo_id / "v2.db")
    else:
        db_path = settings.data_root / "repos" / info.repo_id / "v2.db"
    store = V2Store(db_path, repo_root=root, repo_id=info.repo_id)
    if fast_focus_paths is not None:
        # Avoid acquiring a write lock to update scope.snapshot on every read-only warm pull;
        # respect `branch_epoch` & branch delete+recreate reflog origin (D-R5-04 / D4-24)!
        epoch = int(store.get_meta(f"branch_epoch:{root}:{info.ref}", "0") or "0")
        eff_ref = info.ref if epoch == 0 else f"{info.ref}#e{epoch}"
        existing_row = store.conn.execute(
            "SELECT id, worktree, ref, snapshot, index_state FROM scope WHERE worktree = ? AND ref = ?",
            (str(root), eff_ref),
        ).fetchone()
        branch_recreated = False
        if existing_row is not None and info.is_repo and info.ref not in ("local", "unborn") and not info.ref.startswith("detached:"):
            cur_orig, last_rl = V2Store._read_branch_reflog_info(info.common_dir, info.ref)
            prev_orig = store.get_meta(f"scope_branch_origin:{existing_row['id']}")
            prev_tip = store.get_meta(f"scope_branch_tip:{existing_row['id']}")
            if cur_orig and prev_orig and cur_orig != prev_orig:
                branch_recreated = True
            elif info.head and prev_tip and info.head != prev_tip and last_rl and ("\treset: moving to " in last_rl or "\tbranch: Reset to " in last_rl):
                branch_recreated = True
        if existing_row is not None and not branch_recreated:
            snap = existing_row["snapshot"] or gitmeta.fast_context_snapshot(info, fast_focus_paths)
            scope = Scope(
                id=existing_row["id"],
                worktree=existing_row["worktree"],
                ref=info.ref,
                snapshot=snap,
                index_state=existing_row["index_state"],
            )
        else:
            snap = gitmeta.snapshot_token(root, ref=info.ref, head=info.head)
            scope = store.ensure_scope(root, info.ref, snap, index_state="partial", mark_dirty_on_drift=False)
    else:
        snap = gitmeta.snapshot_token(root, ref=info.ref, head=info.head)
        scope = store.ensure_scope(root, info.ref, snap, index_state="partial", mark_dirty_on_drift=False)
    return root, settings, store, scope


def _coverage_dict(store: V2Store, scope: Scope) -> dict[str, Any]:
    row = store.conn.execute(
        "SELECT "
        "(SELECT COUNT(*) FROM node WHERE scope_id = ? AND key LIKE 'file:%') AS nf, "
        "(SELECT COUNT(*) FROM node WHERE scope_id = ? AND key LIKE 'symbol:%') AS ns, "
        "(SELECT COUNT(*) FROM active WHERE scope_id = ? AND state IN ('active','disputed','candidate')) AS nc",
        (scope.id, scope.id, scope.id),
    ).fetchone()
    return {
        "scope_id": scope.id,
        "ref": scope.ref,
        "index_state": scope.index_state,
        "indexed_files": int(row["nf"]),
        "indexed_symbols": int(row["ns"]),
        "live_claims": int(row["nc"]),
    }


def _cmd_init(args: argparse.Namespace) -> int:
    from . import adapter, index, migrate, worker

    t0 = time.monotonic()
    info = gitmeta.probe_repo(Path(args.repo).resolve() if args.repo else Path.cwd())
    root = info.worktree
    settings = config.load_settings(
        store_dir=args.store_dir,
        tla_jar=getattr(args, "tla_jar", None),
        java_path=getattr(args, "java_path", None),
    )
    db_path, repo_id = store_path_for_repo(root, settings)
    warnings: list[str] = []
    result_data: dict[str, Any] = {
        "repo_root": str(root),
        "repo_id": repo_id,
        "store_path": str(db_path),
        "ref": info.ref,
        "dry_run": bool(args.dry_run),
    }

    if args.import_v1:
        v1_path = Path(args.import_v1).expanduser()
        if v1_path.is_dir():
            cand = v1_path / ".omni-memory" / "omni.db"
            v1_path = cand if cand.is_file() else (v1_path / "omni.db")
        try:
            mig_receipt = migrate.import_v1_store(db_path, v1_path, root, dry_run=bool(args.dry_run))
            result_data["v1_migration"] = mig_receipt
        except migrate.MigrationError as exc:
            if args.json:
                _emit_json(_envelope(snapshot="", coverage={}, warnings=["migration_error"], data={"error": "migration_error", "message": str(exc)}))
            else:
                sys.stderr.write(f"error: {exc}\n")
            return 2

    # Audit #9: --dry-run MUST NOT create or mutate the V2 SQLite store even with --host or --import-specular!
    if args.dry_run:
        inv = gitmeta.list_inventory(root)
        result_data["inventory_count"] = len(inv)
        snap = gitmeta.snapshot_token(root, ref=info.ref, head=info.head)
        if args.import_specular:
            dummy_scope = Scope(id="dry-run", worktree=str(root), ref=info.ref, snapshot=snap, index_state="partial")
            try:
                result_data["specular_import"] = worker.import_specular_dir(
                    None, dummy_scope, Path(args.import_specular), dry_run=True  # type: ignore[arg-type]
                )
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 2
        if args.host:
            try:
                if args.remove:
                    if db_path.is_file():
                        with V2Store(db_path, repo_root=root, repo_id=repo_id) as st:
                            result_data["adapter"] = adapter.remove_host_adapter(st, root, args.host, dry_run=True)
                    else:
                        result_data["adapter"] = {"host": args.host, "dry_run": True, "removed": [], "preserved": []}
                else:
                    result_data["adapter"] = adapter.install_host_adapter(None, root, args.host, dry_run=True)  # type: ignore[arg-type]
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 2
        env = _envelope(
            snapshot=snap,
            coverage={"index_state": "partial", "inventory_files": len(inv)},
            warnings=warnings,
            data=result_data,
        )
        if args.json:
            _emit_json(env)
        else:
            print(f"Omni-Memory V2 dry-run: {root} ({len(inv)} inventory files, store={db_path})")
        return 0

    store = V2Store(db_path, repo_root=root, repo_id=repo_id)
    try:
        snap = gitmeta.snapshot_token(root, ref=info.ref, head=info.head)
        scope = store.ensure_scope(root, info.ref, snap, index_state="partial")
        inv = gitmeta.list_inventory(root)
        result_data["inventory_count"] = len(inv)

        idx_summary = index.index_repository(store, scope, root, max_files=args.index_limit)
        result_data["index"] = idx_summary
        scope = store.get_scope(scope.id) or scope

        if args.import_specular:
            try:
                result_data["specular_import"] = worker.import_specular_dir(
                    store, scope, Path(args.import_specular), dry_run=False
                )
            except (ValueError, OSError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 2

        if args.host:
            try:
                if args.remove:
                    ad_res = adapter.remove_host_adapter(store, root, args.host, dry_run=False)
                else:
                    ad_res = adapter.install_host_adapter(store, root, args.host, dry_run=False)
                result_data["adapter"] = ad_res
            except (ValueError, OSError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 2

        if getattr(args, "discover", False):
            from . import discover
            result_data["discovery"] = discover.discover_cold_repo(
                store, scope, root, record_candidates=True, verify=bool(getattr(args, "verify", False)), settings=settings
            )

        if getattr(args, "brief", False):
            from . import discover
            result_data["discovery_brief"] = discover.build_discovery_brief(store, scope, root)

        if getattr(args, "ingest_mapping", None):
            from . import discover
            raw_src = args.ingest_mapping
            try:
                raw_txt = sys.stdin.read() if raw_src == "-" else Path(raw_src).read_text(encoding="utf-8")
                mapping_obj = json.loads(raw_txt)
                result_data["llm_mapping"] = discover.ingest_llm_mapping(
                    store, scope, root, mapping_obj, settings=settings, verify=True
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                sys.stderr.write(f"error: invalid mapping payload: {exc}\n")
                return 2

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        store.record_budget(scope.id, "init", cpu_ms=elapsed_ms)
        cov = _coverage_dict(store, scope)
        env = _envelope(snapshot=scope.snapshot, coverage=cov, warnings=warnings, data=result_data)
        if args.json:
            _emit_json(env)
        else:
            print(
                f"Initialized Omni-Memory V2 for {root.name} (ref={scope.ref}, "
                f"index={scope.index_state}, files={len(inv)}, claims={cov['live_claims']})"
            )
        return 0
    finally:
        store.close()


def _resolve_cli_file_path(raw_path: Optional[str], invoke_dir: Path, repo_root: Path) -> Optional[str]:
    """Resolve a user-supplied `--file` path relative to `invoke_dir` (cwd / `--repo` subdir) first (RT6-C07)."""
    if not raw_path:
        return None
    p = Path(raw_path)
    if not p.is_absolute() and invoke_dir.resolve() != repo_root.resolve():
        sub_norm = gitmeta.normalize_rel_path(str(invoke_dir / raw_path), repo_root)
        root_norm = gitmeta.normalize_rel_path(raw_path, repo_root)
        if sub_norm and (repo_root / sub_norm).exists():
            return sub_norm
        if root_norm and (repo_root / root_norm).exists():
            return root_norm
        if sub_norm:
            return sub_norm
    return gitmeta.normalize_rel_path(raw_path, repo_root) or raw_path


def _resolve_cli_symbol(raw_sym: Optional[str], invoke_dir: Path, repo_root: Path) -> Optional[str]:
    """Resolve a user-supplied `--symbol file.py::fn` relative to `invoke_dir` first (RT6-C07)."""
    if not raw_sym:
        return None
    s = raw_sym.strip()
    if "::" in s:
        fp, qn = s.split("::", 1)
        resolved_fp = _resolve_cli_file_path(fp, invoke_dir, repo_root)
        if resolved_fp:
            return f"{resolved_fp}::{qn}"
    return s


def _cmd_context(args: argparse.Namespace) -> int:
    from . import context, worker as worker_mod

    t0 = time.monotonic()
    invoke_dir = Path(args.repo).resolve() if getattr(args, "repo", None) else Path.cwd()
    # Fast-path warm context pull ONLY for pure file-focused pulls (C20)
    use_fast = bool(args.file) and not args.receipt and not args.export and not args.claim and not args.cursor
    focus_list: Optional[list[str]] = None
    if use_fast:
        info_pre = gitmeta.probe_repo(invoke_dir)
        nf = _resolve_cli_file_path(args.file, invoke_dir, info_pre.worktree)
        focus_list = [nf] if nf else []

    root, settings, store, scope = _open_repo_context(args, fast_focus_paths=focus_list)
    eff_file = _resolve_cli_file_path(args.file, invoke_dir, root) if args.file else None
    eff_symbol = _resolve_cli_symbol(args.symbol, invoke_dir, root) if args.symbol else None
    warnings: list[str] = []
    try:
        # Req 4, 5, A-13, C01: Reconcile freshness BEFORE ALL context branches
        # (--receipt, --cursor, --claim, --export, and default query)!
        worker_mod.reconcile_scope_freshness(store, scope, root, settings=settings)
        scope = store.get_scope(scope.id) or scope

        if args.receipt and not args.file and not args.query and not args.symbol and not args.claim:
            res = context.revalidate_receipt(store, scope, args.receipt, repo_root=root)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=res)
            if args.json:
                _emit_json(env)
            else:
                status = "VALID" if res["valid"] else f"STALE ({', '.join(res.get('mismatches') or [res.get('reason', '')])})"
                print(f"Receipt {args.receipt}: {status}")
            return 0

        if args.cursor:
            res = context.resume_cursor(store, scope, args.cursor, repo_root=root)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=res)
            if args.json:
                _emit_json(env)
            else:
                for it in res.get("items") or []:
                    print(f"- [{it['claim_id']} v{it['version']}] {it.get('wording') or it.get('notice')}")
            return 0

        if args.claim:
            detail = context.get_claim_detail(store, scope, args.claim)
            if detail is None:
                if args.json:
                    _emit_json(
                        _envelope(
                            snapshot=scope.snapshot,
                            coverage=_coverage_dict(store, scope),
                            warnings=["claim_not_found"],
                            data={"error": "claim_not_found", "claim_id": args.claim},
                        )
                    )
                else:
                    sys.stderr.write(f"error: claim '{args.claim}' not found in scope {scope.ref}\n")
                return 2
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=detail)
            if args.json:
                _emit_json(env)
            else:
                print(f"{detail['claim_id']} v{detail['version']} ({detail['state']}, {detail['authority']})")
                print(f"  {detail['wording']}")
                if detail.get("exception"):
                    print(f"  Exception: {detail['exception']}")
                print(f"  Evidence: {detail['evidence_summary']}")
            return 0

        if args.export or getattr(args, "spec_dir", None):
            if getattr(args, "spec_dir", None):
                from . import blueprint
                exported = blueprint.export_spec_blueprint(store, scope, root, Path(args.spec_dir))
            else:
                exported = context.export_scope_claims(store, scope)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=exported)
            if args.json:
                _emit_json(env)
            elif getattr(args, "spec_dir", None):
                print(
                    f"Exported Spec Blueprint to {exported['out_dir']} "
                    f"(digest={exported['spec_digest'][:16]}..., models={exported['counts']['models']}, "
                    f"files={len(exported['files_written'])})"
                )
            else:
                print(f"Exported {exported['count']} claims for ref={scope.ref}")
            return 0

        # Prioritize active file indexing if file is not yet indexed
        if eff_file:
            norm_f = gitmeta.normalize_rel_path(eff_file, root)
            if norm_f and (root / norm_f).is_file():
                if store.get_node(scope.id, f"file:{norm_f}") is None:
                    from . import index as index_mod
                    index_mod.ensure_file_indexed(store, scope, root, norm_f)
                    scope = store.get_scope(scope.id) or scope

        data = context.query_context(
            store,
            scope,
            repo_root=root,
            file_path=eff_file,
            symbol=eff_symbol,
            query=args.query,
            budget_chars=settings.context_chars,
        )
        if args.receipt:
            data["revalidation"] = context.revalidate_receipt(store, scope, args.receipt, repo_root=root)

        cov = _coverage_dict(store, scope)
        env = _envelope(snapshot=scope.snapshot, coverage=cov, warnings=warnings, data=data)
        if args.json:
            _emit_json(env)
        else:
            if not data["items"]:
                print(f"No matching obligations (index={scope.index_state}, gaps={data['gaps']})")
            for it in data["items"]:
                if it.get("expand_before_relying"):
                    print(f"! [{it['claim_id']} v{it['version']}] {it['notice']}")
                else:
                    exc = f" | Exception: {it['exception']}" if it.get("exception") else ""
                    print(
                        f"- [{it['claim_id']} v{it['version']} {it['authority']}/{it['state']}] "
                        f"{it['wording']}{exc}\n  Evidence: {it['evidence_summary']}"
                    )
            if data["overflow_count"]:
                print(f"({data['overflow_count']} more — resume with --cursor {data['cursor']})")
            print(f"Receipt: {data['receipt']}")
        return 0
    finally:
        store.close()


def _cmd_record(args: argparse.Namespace) -> int:
    from . import claims, model

    if not args.stdin:
        msg = "`omni-memory record` requires `--stdin` with a contract-1 JSON payload."
        if args.json:
            _emit_json(_envelope(snapshot="", coverage={}, warnings=["missing_stdin_flag"], data={"error": "missing_stdin_flag", "message": msg}))
        else:
            sys.stderr.write(f"error: {msg}\n")
        return 2
    raw = sys.stdin.read()
    if not raw.strip():
        msg = "empty stdin payload."
        if args.json:
            _emit_json(_envelope(snapshot="", coverage={}, warnings=["empty_stdin"], data={"error": "empty_stdin", "message": msg}))
        else:
            sys.stderr.write(f"error: {msg}\n")
        return 2
    try:
        parsed = json.loads(raw)
        # Audit #8: Enforce strict duplicate-key & float rejection on model proposals!
        if isinstance(parsed, dict) and parsed.get("op") == "propose_model":
            parsed = model.parse_strict_json(raw)
        elif isinstance(parsed, list) and any(isinstance(x, dict) and x.get("op") == "propose_model" for x in parsed):
            parsed = model.parse_strict_json(raw)
    except (json.JSONDecodeError, model.IRValidationError) as exc:
        msg = f"invalid JSON on stdin: {exc}"
        if args.json:
            _emit_json(_envelope(snapshot="", coverage={}, warnings=["invalid_json"], data={"error": "invalid_json", "message": msg}))
        else:
            sys.stderr.write(f"error: {msg}\n")
        return 2

    root, settings, store, scope = _open_repo_context(args)
    try:
        from . import worker as worker_mod
        # C4-15: Reconcile freshness BEFORE applying records/traces so new symbols & stale models are accurate!
        worker_mod.reconcile_scope_freshness(store, scope, root, settings=settings)
        scope = store.get_scope(scope.id) or scope
        try:
            if isinstance(parsed, list):
                receipts = claims.apply_batch(
                    store, scope, parsed, repo_root=root, direct_user=bool(args.direct_user)
                )
                data: Any = {"batch": True, "receipts": receipts}
                warnings = [w for r in receipts for w in (r.get("warnings") or [])]
            else:
                receipt = claims.apply_record(
                    store, scope, parsed, repo_root=root, direct_user=bool(args.direct_user)
                )
                data = receipt
                warnings = list(receipt.get("warnings") or [])
        except claims.ClaimError as exc:
            err_env = _envelope(
                snapshot=scope.snapshot,
                coverage=_coverage_dict(store, scope),
                warnings=[exc.code],
                data={"error": exc.code, "message": exc.message, "detail": exc.detail},
            )
            if args.json:
                _emit_json(err_env)
            else:
                sys.stderr.write(f"error [{exc.code}]: {exc.message}\n")
            return 2

        store.record_budget(scope.id, "record", input_bytes=len(raw.encode("utf-8")))
        env = _envelope(
            snapshot=scope.snapshot,
            coverage=_coverage_dict(store, scope),
            warnings=warnings,
            data=data,
        )
        if args.json:
            _emit_json(env)
        else:
            if isinstance(data, dict) and data.get("batch"):
                print(f"Recorded {len(data['receipts'])} item(s).")
            else:
                print(
                    f"Recorded {data.get('claim_id', data.get('op'))} "
                    f"v{data.get('version', '?')} ({data.get('state', 'ok')})"
                )
        return 0
    finally:
        store.close()


def _cmd_check(args: argparse.Namespace) -> int:
    from . import checks, worker

    root, settings, store, scope = _open_repo_context(args)
    warnings: list[str] = []
    try:
        if args.status:
            # C01: Reconcile out-of-band / committed drift before reporting status!
            worker.reconcile_scope_freshness(store, scope, root, settings=settings)
            scope = store.get_scope(scope.id) or scope
            cov = _coverage_dict(store, scope)
            targets = [
                dict(r)
                for r in store.conn.execute(
                    "SELECT claim_id, version, stage, generation, input_key, model_digest, published "
                    "FROM target WHERE scope_id = ? ORDER BY claim_id, version, stage",
                    (scope.id,),
                ).fetchall()
            ]
            jobs = [
                dict(r)
                for r in store.conn.execute(
                    "SELECT id, claim_id, version, stage, generation, state, attempts "
                    "FROM job WHERE scope_id = ? ORDER BY due_at DESC LIMIT 20",
                    (scope.id,),
                ).fetchall()
            ]
            adapters = [
                dict(r)
                for r in store.conn.execute(
                    "SELECT id, host, target_path, active, installed_at FROM adapter_install ORDER BY installed_at DESC"
                ).fetchall()
            ]
            externals = [
                dict(r)
                for r in store.conn.execute(
                    "SELECT source_kind, root_dir, rel_path, artifact_type, digest FROM external_artifact WHERE scope_id = ?",
                    (scope.id,),
                ).fetchall()
            ]
            tool_status = checks.toolchain_status(settings)
            data = {
                "coverage": cov,
                "toolchain": tool_status,
                "targets": targets,
                "jobs": jobs,
                "adapters": adapters,
                "external_artifacts": externals,
                "budget": store.budget_summary(),
                "settings": settings.to_public_dict(),
            }
            env = _envelope(snapshot=scope.snapshot, coverage=cov, warnings=warnings, data=data)
            if args.json:
                _emit_json(env)
            else:
                print(
                    f"Scope {scope.ref}: index={scope.index_state}, files={cov['indexed_files']}, "
                    f"claims={cov['live_claims']}, targets={len(targets)}, "
                    f"java={tool_status.get('java_available')}, tla_jar={tool_status.get('tla_jar_available')}"
                )
            return 0

        focused_list = (
            [a.strip() for a in args.focused.split(",") if a.strip()]
            if getattr(args, "focused", None)
            else None
        )
        check_res = worker.run_check_command(
            store,
            scope,
            root,
            settings,
            claim_id=args.claim_id,
            wait=bool(args.wait),
            focused_actions=focused_list,
        )
        warnings.extend(check_res.get("warnings") or [])
        env = _envelope(
            snapshot=scope.snapshot,
            coverage=_coverage_dict(store, scope),
            warnings=warnings,
            data=check_res,
        )
        if args.json:
            _emit_json(env)
        else:
            print(f"Check result: {check_res.get('status')} ({check_res.get('summary', '')})")
        return int(check_res.get("exit_code", 0))
    finally:
        store.close()


def _cmd_hook(args: argparse.Namespace) -> int:
    from . import adapter
    return adapter.handle_hook_cli(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="omni-memory",
        description="Omni-Memory V2 — behavioral memory for existing repositories.",
    )
    parser.add_argument("--version", action="version", version=f"omni-memory {__version__}")
    parser.add_argument("--repo", default=None, help="Target repository directory (defaults to cwd).")
    parser.add_argument("--store-dir", default=None, help="Override private store directory.")
    parser.add_argument("--tla-jar", default=None, help="Override local tla2tools.jar path.")
    parser.add_argument("--java-path", default=None, help="Override local java binary path.")
    parser.add_argument("--max-heap-mb", type=int, default=None, help="Maximum JVM heap in MiB.")
    parser.add_argument("--worker-seconds", type=int, default=None, help="Per-job checker timeout in seconds.")
    parser.add_argument("--repo-hour-seconds", type=int, default=None, help="Rolling-hour checker CPU budget in seconds.")
    parser.add_argument("--context-chars", type=int, default=None, help="Maximum context character budget.")

    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Initialize private per-repo store, inventory, and optional imports/adapters.")
    p_init.add_argument("--import-v1", default=None, help="Path to V1 .omni-memory/omni.db (read-only import).")
    p_init.add_argument("--import-specular", default=None, help="Path to Specular output directory (read-only import).")
    p_init.add_argument("--host", choices=["claude", "codex"], default=None, help="Register or remove project-local host adapter.")
    p_init.add_argument("--remove", action="store_true", help="Reverse recorded V2-owned adapter registration.")
    p_init.add_argument("--discover", action="store_true", help="Auto-discover domain entities, state machines, DB contracts, and candidate invariants on a cold repo.")
    p_init.add_argument("--verify", action="store_true", help="Run local SANY/TLC verification on discovered candidate invariants.")
    p_init.add_argument("--brief", action="store_true", help="Emit structured LLM-assisted discovery brief for mapping a cold repo.")
    p_init.add_argument("--ingest-mapping", default=None, help="Ingest and formally verify an LLM mapping JSON file (or '-' for stdin).")
    p_init.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files or store.")
    p_init.add_argument("--index-limit", type=int, default=500, help="Bounded initial file index count.")
    p_init.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    p_ctx = sub.add_parser("context", help="Retrieve applicable obligations, exceptions, witnesses, and receipt.")
    p_ctx.add_argument("--file", default=None, help="Target source file path.")
    p_ctx.add_argument("--symbol", default=None, help="Qualified symbol (e.g. booking.py::hold).")
    p_ctx.add_argument("--query", default=None, help="Task or question text.")
    p_ctx.add_argument("--receipt", default=None, help="Receipt token to revalidate.")
    p_ctx.add_argument("--cursor", default=None, help="Overflow cursor token.")
    p_ctx.add_argument("--claim", default=None, help="Return full detail for a specific claim ID.")
    p_ctx.add_argument("--export", action="store_true", help="Export scoped claims (excluding raw prompts).")
    p_ctx.add_argument("--spec-dir", default=None, help="Export a portable Spec Blueprint directory (SPEC.md, spec.json, schema.sql, models/*.tla, conformance/traces.ndjson).")
    p_ctx.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    p_rec = sub.add_parser("record", help="Record a validated claim, correction, model proposal, trace, or retirement.")
    p_rec.add_argument("--stdin", action="store_true", help="Read contract-1 JSON payload from stdin.")
    p_rec.add_argument("--direct-user", action="store_true", help="Explicit direct user entry (grants user_stated authority).")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    p_chk = sub.add_parser("check", help="Schedule affected checks, inspect status, or wait for checker verdict.")
    p_chk.add_argument("claim_id", nargs="?", default=None, help="Optional claim ID to check.")
    p_chk.add_argument("--status", action="store_true", help="Inspect coverage, missing tools, jobs, and costs.")
    p_chk.add_argument("--wait", action="store_true", help="Wait synchronously for the check generation.")
    p_chk.add_argument("--focused", default=None, help="Comma-separated action names for focused wrapper verification.")
    p_chk.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    p_hook = sub.add_parser("hook", help=argparse.SUPPRESS)
    p_hook.add_argument("hook_args", nargs="*", help=argparse.SUPPRESS)

    return parser


_GLOBAL_VALUE_OPTS = frozenset({
    "--repo", "--store-dir", "--tla-jar", "--java-path",
    "--max-heap-mb", "--worker-seconds", "--repo-hour-seconds", "--context-chars",
})


def _first_subcommand(raw_argv: list[str]) -> Optional[str]:
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok in _GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Actionable 1-release migration errors for retired & unknown commands (Section 8.1)
    first_positional = _first_subcommand(raw_argv)
    if first_positional is not None and first_positional not in PUBLIC_COMMANDS:
        if first_positional in RETIRED_V1_COMMANDS:
            msg = f"Command `{first_positional}` was retired in Omni-Memory V2. {RETIRED_V1_COMMANDS[first_positional]}"
            err_code = "retired_v1_command"
        else:
            msg = (
                f"Unknown or retired command `{first_positional}`. "
                "Omni-Memory V2 public commands are: `init`, `context`, `record`, `check`."
            )
            err_code = "unknown_or_retired_command"
        if "--json" in raw_argv:
            _emit_json(
                _envelope(
                    snapshot="",
                    coverage={},
                    warnings=[err_code],
                    data={"error": err_code, "command": first_positional, "guidance": msg},
                )
            )
        else:
            sys.stderr.write(f"error: {msg}\n")
        return 2

    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.command == "init":
        return _cmd_init(args)
    if args.command == "context":
        return _cmd_context(args)
    if args.command == "record":
        return _cmd_record(args)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "hook":
        return _cmd_hook(args)

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
