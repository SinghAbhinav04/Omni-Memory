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
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Optional

from . import CONTRACT_VERSION, __version__, claims, config, context, gitmeta, migrate
from .store import Scope, V2Store, store_path_for_repo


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
    fast_snapshot_paths: Optional[list[str]] = None,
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
    if fast_snapshot_paths is not None:
        snap = gitmeta.snapshot_token(root, dirty_paths=fast_snapshot_paths, ref=info.ref, head=info.head)
    else:
        snap = gitmeta.snapshot_token(root, ref=info.ref, head=info.head)
    scope = store.ensure_scope(root, info.ref, snap, index_state="partial")
    return root, settings, store, scope


def _coverage_dict(store: V2Store, scope: Scope) -> dict[str, Any]:
    node_count = int(
        store.conn.execute("SELECT COUNT(*) FROM node WHERE scope_id = ? AND key LIKE 'file:%'", (scope.id,)).fetchone()[0]
    )
    sym_count = int(
        store.conn.execute("SELECT COUNT(*) FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'", (scope.id,)).fetchone()[0]
    )
    claim_count = int(
        store.conn.execute(
            "SELECT COUNT(*) FROM active WHERE scope_id = ? AND state IN ('active','disputed','candidate')",
            (scope.id,),
        ).fetchone()[0]
    )
    return {
        "scope_id": scope.id,
        "ref": scope.ref,
        "index_state": scope.index_state,
        "indexed_files": node_count,
        "indexed_symbols": sym_count,
        "live_claims": claim_count,
    }


def _cmd_init(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    root = gitmeta.worktree_root(Path(args.repo).resolve() if args.repo else Path.cwd())
    settings = config.load_settings(store_dir=args.store_dir)
    db_path, repo_id = store_path_for_repo(root, settings)
    warnings: list[str] = []
    result_data: dict[str, Any] = {
        "repo_root": str(root),
        "repo_id": repo_id,
        "store_path": str(db_path),
        "ref": gitmeta.current_ref(root),
        "dry_run": bool(args.dry_run),
    }

    # Optional V1 read-only import
    if args.import_v1:
        v1_path = Path(args.import_v1).expanduser()
        if v1_path.is_dir():
            cand = v1_path / ".omni-memory" / "omni.db"
            v1_path = cand if cand.is_file() else (v1_path / "omni.db")
        try:
            mig_receipt = migrate.import_v1_store(db_path, v1_path, root, dry_run=bool(args.dry_run))
            result_data["v1_migration"] = mig_receipt
        except migrate.MigrationError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2

    if args.dry_run and not args.host and not args.import_specular:
        inv = gitmeta.list_inventory(root)
        result_data["inventory_count"] = len(inv)
        env = _envelope(
            snapshot=gitmeta.snapshot_token(root),
            coverage={"index_state": "partial", "inventory_files": len(inv)},
            warnings=warnings,
            data=result_data,
        )
        if args.json:
            _emit_json(env)
        else:
            print(f"Omni-Memory V2 dry-run: {root} ({len(inv)} inventory files, store={db_path})")
        return 0

    # Initialize / open V2 store and inventory paths
    store = V2Store(db_path, repo_root=root, repo_id=repo_id)
    try:
        ref = gitmeta.current_ref(root)
        snap = gitmeta.snapshot_token(root)
        scope = store.ensure_scope(root, ref, snap, index_state="partial")
        inv = gitmeta.list_inventory(root)
        result_data["inventory_count"] = len(inv)

        # Index supported source if M2 index module is available (bounded fast pass on init)
        try:
            from . import index as index_mod
            idx_summary = index_mod.index_repository(store, scope, root, max_files=args.index_limit)
            result_data["index"] = idx_summary
            scope = store.get_scope(scope.id) or scope
        except ImportError:
            pass

        # Optional Specular read-only import (M5)
        if args.import_specular:
            try:
                from . import worker as worker_mod
                spec_res = worker_mod.import_specular_dir(
                    store, scope, Path(args.import_specular), dry_run=bool(args.dry_run)
                )
                result_data["specular_import"] = spec_res
            except ImportError:
                warnings.append("specular_import_not_available_yet")
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 2

        # Optional host adapter registration / removal (M3)
        if args.host:
            try:
                from . import adapter as adapter_mod
                if args.remove:
                    ad_res = adapter_mod.remove_host_adapter(store, root, args.host, dry_run=bool(args.dry_run))
                else:
                    ad_res = adapter_mod.install_host_adapter(store, root, args.host, dry_run=bool(args.dry_run))
                result_data["adapter"] = ad_res
            except ImportError:
                warnings.append("host_adapter_not_available_yet")
            except ValueError as exc:
                sys.stderr.write(f"error: {exc}\n")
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


def _cmd_context(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    root, settings, store, scope = _open_repo_context(args)
    warnings: list[str] = []
    try:
        # Receipt-only revalidation
        if args.receipt and not args.file and not args.query and not args.symbol and not args.claim:
            res = context.revalidate_receipt(store, scope, args.receipt, repo_root=root)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=res)
            if args.json:
                _emit_json(env)
            else:
                status = "VALID" if res["valid"] else f"STALE ({', '.join(res.get('mismatches') or [res.get('reason', '')])})"
                print(f"Receipt {args.receipt}: {status}")
            return 0

        # Cursor continuation
        if args.cursor:
            res = context.resume_cursor(store, scope, args.cursor)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=res)
            if args.json:
                _emit_json(env)
            else:
                for it in res.get("items") or []:
                    print(f"- [{it['claim_id']} v{it['version']}] {it.get('wording') or it.get('notice')}")
            return 0

        # Claim detail view
        if args.claim:
            detail = context.get_claim_detail(store, scope, args.claim)
            if detail is None:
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

        # Scoped export for rollback/portability
        if args.export:
            exported = context.export_scope_claims(store, scope)
            env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=exported)
            if args.json:
                _emit_json(env)
            else:
                print(f"Exported {exported['count']} claims for ref={scope.ref}")
            return 0

        # Prioritize active file indexing if file is specified and not yet indexed (fast single-file path, H08!)
        if args.file:
            try:
                from . import index as index_mod
                norm_f = gitmeta.normalize_rel_path(args.file, root)
                if norm_f and (root / norm_f).is_file():
                    index_mod.ensure_file_indexed(store, scope, root, norm_f)
                    scope = store.get_scope(scope.id) or scope
            except ImportError:
                pass

        data = context.query_context(
            store,
            scope,
            repo_root=root,
            file_path=args.file,
            symbol=args.symbol,
            query=args.query,
            budget_chars=settings.context_chars,
        )
        if args.receipt:
            data["revalidation"] = context.revalidate_receipt(store, scope, args.receipt, repo_root=root)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        store.record_budget(scope.id, "context", cpu_ms=elapsed_ms)
        env = _envelope(snapshot=scope.snapshot, coverage=_coverage_dict(store, scope), warnings=warnings, data=data)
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
    if not args.stdin:
        sys.stderr.write("error: `omni-memory record` requires `--stdin` with a contract-1 JSON payload.\n")
        return 2
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stderr.write("error: empty stdin payload.\n")
        return 2
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"error: invalid JSON on stdin: {exc}\n")
        return 2

    root, settings, store, scope = _open_repo_context(args)
    try:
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
    root, settings, store, scope = _open_repo_context(args)
    warnings: list[str] = []
    try:
        if args.status:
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
            tool_status = {"java_available": False, "tla_jar_configured": bool(settings.tla_jar)}
            try:
                from . import checks as checks_mod
                tool_status = checks_mod.toolchain_status(settings)
            except ImportError:
                pass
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

        # Schedule and optionally wait for checks (implemented in M4/M5)
        try:
            from . import worker as worker_mod
        except ImportError:
            msg = "Formal checker worker is not available in this build slice."
            env = _envelope(
                snapshot=scope.snapshot,
                coverage=_coverage_dict(store, scope),
                warnings=["worker_unavailable"],
                data={"status": "unavailable", "message": msg},
            )
            if args.json:
                _emit_json(env)
            else:
                sys.stderr.write(f"warning: {msg}\n")
            return 3

        check_res = worker_mod.run_check_command(
            store,
            scope,
            root,
            settings,
            claim_id=args.claim_id,
            wait=bool(args.wait),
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
    try:
        from . import adapter as adapter_mod
    except ImportError:
        # Private hooks must never break the editor (Section 2.2)
        return 0
    return adapter_mod.handle_hook_cli(args)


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

    # init
    p_init = sub.add_parser("init", help="Initialize private per-repo store, inventory, and optional imports/adapters.")
    p_init.add_argument("--import-v1", default=None, help="Path to V1 .omni-memory/omni.db (read-only import).")
    p_init.add_argument("--import-specular", default=None, help="Path to Specular output directory (read-only import).")
    p_init.add_argument("--host", choices=["claude", "codex"], default=None, help="Register or remove project-local host adapter.")
    p_init.add_argument("--remove", action="store_true", help="Reverse recorded V2-owned adapter registration.")
    p_init.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files or store.")
    p_init.add_argument("--index-limit", type=int, default=500, help="Bounded initial file index count.")
    p_init.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    # context
    p_ctx = sub.add_parser("context", help="Retrieve applicable obligations, exceptions, witnesses, and receipt.")
    p_ctx.add_argument("--file", default=None, help="Target source file path.")
    p_ctx.add_argument("--symbol", default=None, help="Qualified symbol (e.g. booking.py::hold).")
    p_ctx.add_argument("--query", default=None, help="Task or question text.")
    p_ctx.add_argument("--receipt", default=None, help="Receipt token to revalidate.")
    p_ctx.add_argument("--cursor", default=None, help="Overflow cursor token.")
    p_ctx.add_argument("--claim", default=None, help="Return full detail for a specific claim ID.")
    p_ctx.add_argument("--export", action="store_true", help="Export scoped claims (excluding raw prompts).")
    p_ctx.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    # record
    p_rec = sub.add_parser("record", help="Record a validated claim, correction, model proposal, trace, or retirement.")
    p_rec.add_argument("--stdin", action="store_true", help="Read contract-1 JSON payload from stdin.")
    p_rec.add_argument("--direct-user", action="store_true", help="Explicit direct user entry (grants user_stated authority).")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    # check
    p_chk = sub.add_parser("check", help="Schedule affected checks, inspect status, or wait for checker verdict.")
    p_chk.add_argument("claim_id", nargs="?", default=None, help="Optional claim ID to check.")
    p_chk.add_argument("--status", action="store_true", help="Inspect coverage, missing tools, jobs, and costs.")
    p_chk.add_argument("--wait", action="store_true", help="Wait synchronously for the check generation.")
    p_chk.add_argument("--json", action="store_true", help="Emit JSON envelope.")

    # Private hook dispatcher (hidden from public help summary)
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

    # Actionable 1-release migration errors for retired V1 commands (Section 8.1)
    first_positional = _first_subcommand(raw_argv)
    if first_positional in RETIRED_V1_COMMANDS:
        msg = f"Command `{first_positional}` was retired in Omni-Memory V2. {RETIRED_V1_COMMANDS[first_positional]}"
        if "--json" in raw_argv:
            _emit_json(
                _envelope(
                    snapshot="",
                    coverage={},
                    warnings=["retired_v1_command"],
                    data={"error": "retired_v1_command", "command": first_positional, "guidance": msg},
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
