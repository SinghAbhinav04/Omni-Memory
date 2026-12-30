"""Sandboxed local SANY & TLC execution and structured log parsing.

Implements Section 5.4 & Section 3.1 (Specular SANY/TLC lessons):
- Resolves `java` and `tla2tools.jar` strictly from user-owned `config.Settings`
  (never from repository files, never downloads executables).
- Executes via argv with NO shell, restricted environment, private temporary
  directory outside the checkout, `-Djava.io.tmpdir=<scratch>`, `-Xmx<heap>m`,
  `-workers 1`, `-cleanup`, and process-group termination on timeout.
- SANY check requires exit code 0, `****** SANY` banner, and absence of
  `*** Errors:` / `Semantic errors:`.
- TLC parser extracts completion status, states generated/distinct/queue,
  violated invariant, per-state diffs, compact causal witness mapped to source
  bindings, and non-vacuity reachability verification.
- Missing Java or JAR degrades gracefully (`status="unavailable"`,
  `verdict="unknown"`), never faking a pass.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from . import config, tla

_SANY_ERRORS_RE = re.compile(r"^\*\*\* Errors:\s*[1-9]|^Semantic errors:", re.MULTILINE)
_TLC_INV_VIOLATED_RE = re.compile(r"^Error:\s+Invariant\s+(\S+)\s+is\s+violated\b", re.MULTILINE)
_TLC_COMPLETE_RE = re.compile(r"Model checking completed\.\s+No error has been found\.", re.MULTILINE)
_TLC_STATS_RE = re.compile(
    r"(\d+)\s+states generated,\s+(\d+)\s+distinct states found,\s+(\d+)\s+states left on queue\."
)
_TLC_DEPTH_RE = re.compile(r"The depth of the complete state graph search is (\d+)\.")
_STATE_HDR_RE = re.compile(r"^State\s+(\d+):\s*(.*)$")
_ASSIGN_RE = re.compile(r"^\s*/\\\s*([^\s=]+)\s*=\s*(.*)$")
_MAX_OUTPUT_BYTES = 262_144


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_java(settings: config.Settings) -> Optional[Path]:
    if settings.java_path and settings.java_path.is_file():
        return settings.java_path
    found = shutil.which("java")
    if found:
        # On macOS, /usr/bin/java is a stub that fails if no JVM is installed; verify quickly!
        p = Path(found)
        try:
            r = subprocess.run(
                [str(p), "-version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if r.returncode == 0:
                return p
        except (OSError, subprocess.SubprocessError):
            return None
    return None


def toolchain_status(settings: config.Settings) -> dict[str, Any]:
    """Report actual availability and content identity of local Java & tla2tools.jar."""
    java = resolve_java(settings)
    java_ver = None
    if java is not None:
        try:
            r = subprocess.run([str(java), "-version"], capture_output=True, text=True, timeout=5)
            out = (r.stderr or r.stdout).strip()
            java_ver = out.splitlines()[0] if out else None
        except (OSError, subprocess.SubprocessError):
            java = None

    jar = settings.tla_jar if (settings.tla_jar and settings.tla_jar.is_file()) else None
    jar_sha = _sha256_file(jar) if jar is not None else None
    missing: list[str] = []
    if java is None:
        missing.append("java")
    if jar is None:
        missing.append("tla2tools.jar")

    return {
        "available": java is not None and jar is not None,
        "java_available": java is not None,
        "java_path": str(java) if java else None,
        "java_version": java_ver,
        "tla_jar_available": jar is not None,
        "tla_jar_path": str(jar) if jar else None,
        "tla_jar_sha256": jar_sha,
        "missing_tools": missing,
    }


def _restricted_env(scratch_dir: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TMPDIR": str(scratch_dir),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def _run_process_tree(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str, bool, int]:
    """Run argv with no shell, bounded output, and full process-group kill on timeout."""
    t0 = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    timed_out = False
    try:
        raw_out, _ = proc.communicate(timeout=timeout_s)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            proc.kill()
        raw_out, _ = proc.communicate()
        rc = -9
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    text = raw_out[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
    return rc, text, timed_out, elapsed_ms


def parse_tlc_states(output: str) -> list[dict[str, Any]]:
    """Parse TLC counterexample trace into structured states with per-step deltas."""
    lines = output.splitlines()
    states: list[dict[str, Any]] = []
    cur_num: Optional[int] = None
    cur_header = ""
    cur_vars: dict[str, str] = {}
    cur_var_name: Optional[str] = None
    cur_buf: list[str] = []

    def _flush_var() -> None:
        nonlocal cur_var_name, cur_buf
        if cur_var_name is not None:
            cur_vars[cur_var_name] = "\n".join(cur_buf).strip()
        cur_var_name = None
        cur_buf = []

    def _flush_state() -> None:
        nonlocal cur_num, cur_header, cur_vars
        _flush_var()
        if cur_num is not None:
            states.append({"step": cur_num - 1, "header": cur_header, "state": dict(cur_vars)})
        cur_num = None
        cur_header = ""
        cur_vars = {}

    for line in lines:
        if _TLC_STATS_RE.search(line) or line.startswith("Finished in "):
            _flush_state()
            break
        m_hdr = _STATE_HDR_RE.match(line)
        if m_hdr:
            _flush_state()
            cur_num = int(m_hdr.group(1))
            cur_header = m_hdr.group(2).strip()
            continue
        if cur_num is not None:
            m_asg = _ASSIGN_RE.match(line)
            if m_asg:
                _flush_var()
                cur_var_name = m_asg.group(1)
                cur_buf = [m_asg.group(2)]
            elif cur_var_name is not None and line.strip():
                cur_buf.append(line.strip())
    _flush_state()

    # Compute compact deltas between consecutive states
    prev: dict[str, str] = {}
    for st in states:
        changed = {
            k: {"was": prev.get(k), "now": v}
            for k, v in st["state"].items()
            if prev.get(k) != v
        }
        st["delta"] = changed
        prev = st["state"]
    return states


def parse_tlc_output(
    output: str,
    returncode: int,
    timed_out: bool,
    *,
    source_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Parse TLC log strictly: missing completion marker or unexpected failure -> `unknown`."""
    stats_m = _TLC_STATS_RE.search(output)
    states_gen = int(stats_m.group(1)) if stats_m else None
    distinct = int(stats_m.group(2)) if stats_m else None
    queue_left = int(stats_m.group(3)) if stats_m else None
    depth_m = _TLC_DEPTH_RE.search(output)
    depth = int(depth_m.group(1)) if depth_m else None

    inv_m = _TLC_INV_VIOLATED_RE.search(output)
    if inv_m:
        violated = inv_m.group(1)
        trace = parse_tlc_states(output)
        witness = {
            "violated_property": violated,
            "initial_state": trace[0]["state"] if trace else {},
            "steps": [
                {
                    "step": s["step"],
                    "header": s["header"],
                    "state": s["state"],
                    "delta": s["delta"],
                }
                for s in trace
            ],
            "source_bindings": source_map,
            "partial_search": bool(timed_out or (queue_left is not None and queue_left > 0)),
        }
        return {
            "verdict": "counterexample",
            "violated_property": violated,
            "states_generated": states_gen,
            "distinct_states": distinct,
            "queue_remaining": queue_left,
            "depth": depth,
            "witness": witness,
            "termination": "invariant_violated",
        }

    if timed_out:
        return {
            "verdict": "partial",
            "violated_property": None,
            "states_generated": states_gen,
            "distinct_states": distinct,
            "queue_remaining": queue_left,
            "depth": depth,
            "witness": None,
            "termination": "timeout",
        }

    if returncode == 0 and _TLC_COMPLETE_RE.search(output) and (queue_left in (None, 0)):
        return {
            "verdict": "complete",
            "violated_property": None,
            "states_generated": states_gen,
            "distinct_states": distinct,
            "queue_remaining": queue_left or 0,
            "depth": depth,
            "witness": None,
            "termination": "completed",
        }

    return {
        "verdict": "unknown" if returncode != 0 else "error",
        "violated_property": None,
        "states_generated": states_gen,
        "distinct_states": distinct,
        "queue_remaining": queue_left,
        "depth": depth,
        "witness": None,
        "termination": f"unexpected_exit_{returncode}",
        "tail": "\n".join(output.splitlines()[-15:]),
    }


def _toolchain_unavailable(status: dict[str, Any], **detail: Any) -> dict[str, Any]:
    return {
        "verdict": "unknown",
        "status": "unavailable",
        "missing_tools": status["missing_tools"],
        "toolchain": status,
        "cpu_ms": 0,
        "witness": None,
        "detail": {
            "reason": "local_toolchain_unavailable",
            "missing_tools": status["missing_tools"],
            **detail,
        },
    }


class _TLCRun:
    """One SANY + TLC session on `spec_name` inside an isolated work dir, sharing a single time budget."""

    def __init__(
        self,
        status: dict[str, Any],
        settings: config.Settings,
        work: Path,
        spec_name: str,
        source_map: dict[str, Any],
        timeout_s: Optional[int],
    ) -> None:
        jtmp = work / "jtmp"
        jtmp.mkdir()
        self.status = status
        self.work = work
        self.spec_name = spec_name
        self.source_map = source_map
        self.budget_s = timeout_s if timeout_s is not None else settings.worker_job_seconds
        self.total_ms = 0
        self._env = _restricted_env(jtmp)
        self._java = [
            status["java_path"], f"-Xmx{settings.max_heap_mb}m", "-XX:+UseParallelGC",
            f"-Djava.io.tmpdir={jtmp}", "-cp", status["tla_jar_path"],
        ]

    def _run(self, args: list[str], timeout_s: int) -> tuple[int, str, bool]:
        rc, out, timed_out, ms = _run_process_tree(
            [*self._java, *args], cwd=self.work, env=self._env, timeout_s=timeout_s
        )
        self.total_ms += ms
        return rc, out, timed_out

    def sany_failure(self, **detail: Any) -> Optional[dict[str, Any]]:
        """Validate syntax & semantics; return the error result, or None when the spec is valid."""
        rc, out, timed_out = self._run(["tla2sany.SANY", self.spec_name], max(5, self.budget_s))
        if not timed_out and rc == 0 and "****** SANY" in out and _SANY_ERRORS_RE.search(out) is None:
            return None
        return {
            "verdict": "error",
            "status": "sany_failed",
            "toolchain": self.status,
            "cpu_ms": self.total_ms,
            "witness": None,
            "detail": {
                "sany_ok": False,
                "sany_rc": rc,
                "timed_out": timed_out,
                "sany_tail": "\n".join(out.splitlines()[-20:]),
                **detail,
            },
        }

    def tlc(self, cfg_name: str, *, timeout_s: Optional[int] = None) -> dict[str, Any]:
        """Run TLC with `cfg_name`, by default within what is left of the budget."""
        if timeout_s is None:
            timeout_s = self.budget_s - int(self.total_ms / 1000)
        rc, out, timed_out = self._run(
            ["tlc2.TLC", "-workers", "1", "-cleanup", "-nowarning", "-config", cfg_name, self.spec_name],
            max(2, timeout_s),
        )
        return parse_tlc_output(out, rc, timed_out, source_map=self.source_map)

    def reaches(self, cfg_name: str, probe: str) -> bool:
        """True when TLC violates the `probe` invariant, i.e. the probed step really can happen."""
        res = self.tlc(cfg_name)
        return res["verdict"] == "counterexample" and res.get("violated_property") == probe

    def result(self, parsed: dict[str, Any], compiled: tla.CompiledTLA, **detail: Any) -> dict[str, Any]:
        return {
            "verdict": parsed["verdict"],
            "status": parsed["termination"],
            "toolchain": self.status,
            "cpu_ms": self.total_ms,
            "witness": parsed["witness"],
            "detail": {
                "sany_ok": True,
                "states_generated": parsed["states_generated"],
                "distinct_states": parsed["distinct_states"],
                "queue_remaining": parsed["queue_remaining"],
                "depth": parsed["depth"],
                "violated_property": parsed["violated_property"],
                "termination": parsed["termination"],
                "model_digest": compiled.model_digest,
                "properties": compiled.property_names,
                **detail,
            },
        }


def run_compiled_check(
    compiled: tla.CompiledTLA,
    settings: config.Settings,
    *,
    timeout_s: Optional[int] = None,
    check_non_vacuity: bool = True,
) -> dict[str, Any]:
    """Execute SANY + TLC (safety + non-vacuity reachability) in an isolated temp directory."""
    status = toolchain_status(settings)
    if not status["available"]:
        return _toolchain_unavailable(status)

    with tempfile.TemporaryDirectory(prefix="omni-tlc-") as tmp_str:
        work = Path(tmp_str)
        name = compiled.module_name

        def _write(filename: str, text: str) -> str:
            (work / filename).write_text(text, encoding="utf-8")
            return filename

        spec = _write(f"{name}.tla", compiled.tla_source)
        cfg = _write(f"{name}.cfg", compiled.cfg_source)
        reach_cfg = _write(f"{name}_Reach.cfg", compiled.reachability_cfg_source)
        run = _TLCRun(status, settings, work, spec, compiled.source_map, timeout_s)

        # 1. SANY syntax & semantic validation
        failure = run.sany_failure()
        if failure is not None:
            return failure

        # 2. TLC safety model check
        parsed = run.tlc(cfg)

        # 3. Positive-control non-vacuity & per-action reachability checks (independent of safety verdict!)
        trigger_reachable: Optional[bool] = None
        dead_actions: list[str] = []
        if check_non_vacuity and parsed["verdict"] == "complete":
            # Violation of NoStepReached means at least one action fired -> non-vacuous!
            trigger_reachable = run.reaches(reach_cfg, "NoStepReached")
            if not trigger_reachable:
                parsed["verdict"] = "partial"
                parsed["termination"] = "vacuous_no_step_reachable"
            elif isinstance(compiled.action_reach_cfgs, dict):
                # RT6-A02 / RT6-A03: Verify EVERY action in a multi-action model can actually fire within
                # `steps < max_steps` so a single unrelated firing action can never mask dead/buggy actions!
                dead_actions = [
                    aname for aname, acfg in compiled.action_reach_cfgs.items()
                    if not run.reaches(_write(f"{name}_Reach_{aname}.cfg", acfg), f"ActionUnreached_{aname}")
                ]
                if dead_actions:
                    parsed["verdict"] = "partial"
                    parsed["termination"] = "dead_action_unreachable"
        elif parsed["verdict"] == "counterexample":
            trigger_reachable = True

        # Optional canary checks (independent diagnostic reachability)
        canary_results: dict[str, Any] = {}
        for cname, ccfg in compiled.canary_cfgs.items():
            c_parsed = run.tlc(_write(f"{name}_{cname}.cfg", ccfg), timeout_s=run.budget_s)
            canary_results[cname] = {
                "reached": c_parsed["verdict"] == "counterexample" and c_parsed.get("violated_property") == cname,
                "verdict": c_parsed["verdict"],
            }

        return run.result(
            parsed,
            compiled,
            coverage_mode="full",
            trigger_reachable=trigger_reachable,
            dead_actions=dead_actions,
            canaries=canary_results,
        )


def run_focused_check(
    base_compiled: tla.CompiledTLA,
    wrapper: dict[str, Any],
    settings: config.Settings,
    *,
    timeout_s: Optional[int] = None,
) -> dict[str, Any]:
    """Execute a thin EXTENDS focused wrapper through real SANY + TLC (Req 10).

    Clearly marks `coverage_mode="focused"`, `selected_actions`, and `omitted_actions`
    so focused checks are never mistaken for full-system proofs.
    """
    status = toolchain_status(settings)
    if not status["available"]:
        return _toolchain_unavailable(status, coverage_mode="focused")

    wrap_mod = wrapper["wrapper_module"]
    with tempfile.TemporaryDirectory(prefix="omni-tlc-focused-") as tmp_str:
        work = Path(tmp_str)
        (work / f"{base_compiled.module_name}.tla").write_text(base_compiled.tla_source, encoding="utf-8")
        (work / f"{wrap_mod}.tla").write_text(wrapper["wrapper_tla"], encoding="utf-8")
        (work / f"{wrap_mod}.cfg").write_text(wrapper["wrapper_cfg"], encoding="utf-8")
        # Build reachability config on FocusedSpec
        reach_lines = [
            ln for ln in wrapper["wrapper_cfg"].splitlines() if not ln.startswith("INVARIANTS ")
        ]
        reach_lines.append("INVARIANTS TypeOK NoStepReached")
        (work / f"{wrap_mod}_Reach.cfg").write_text("\n".join(reach_lines) + "\n", encoding="utf-8")

        # SANY checks the focused wrapper (which EXTENDS the canonical base module)
        run = _TLCRun(status, settings, work, f"{wrap_mod}.tla", base_compiled.source_map, timeout_s)
        failure = run.sany_failure(coverage_mode="focused")
        if failure is not None:
            return failure

        parsed = run.tlc(f"{wrap_mod}.cfg")
        trigger_reachable: Optional[bool] = None
        if parsed["verdict"] == "complete":
            trigger_reachable = run.reaches(f"{wrap_mod}_Reach.cfg", "NoStepReached")
            if not trigger_reachable:
                parsed["verdict"] = "partial"
                parsed["termination"] = "vacuous_no_step_reachable"
        elif parsed["verdict"] == "counterexample":
            trigger_reachable = True

        omitted_prop_writers = list(wrapper.get("omitted_property_writers") or [])
        omitted_typeok_writers = list(wrapper.get("omitted_typeok_writers") or [])
        dep_complete = bool(wrapper.get("dependency_complete", not (omitted_prop_writers or omitted_typeok_writers)))
        # RT05 & A-11: A focused check that omits actions writing property OR TypeOK variables
        # CANNOT claim `complete`! Downgrade passing slice to `partial` (counterexamples stay counterexample!).
        if parsed["verdict"] == "complete" and not dep_complete:
            parsed["verdict"] = "partial"
            parsed["termination"] = (
                "focused_omitted_property_writers"
                if omitted_prop_writers
                else "focused_omitted_typeok_writers"
            )

        return run.result(
            parsed,
            base_compiled,
            coverage_mode="focused",
            selected_actions=wrapper["selected_actions"],
            omitted_actions=wrapper["omitted_actions"],
            omitted_property_writers=omitted_prop_writers,
            omitted_typeok_writers=omitted_typeok_writers,
            dependency_complete=dep_complete,
            trigger_reachable=trigger_reachable,
        )
