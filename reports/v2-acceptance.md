# Omni-Memory V2 Acceptance Report

- **Engineering complete**: `False`
- **Field validated**: `False` (blocked on external human maintainer interview, live Codex CLI, and paid multi-arm LLM runs for V03/V04)
- **Environment**: macOS-12.7.6-x86_64-i386-64bit-Mach-O (x86_64), Python 3.13.18, git version 2.37.1 (Apple Git-137.1)
- **Local Checker Toolchain**: openjdk version "21.0.13.1" 2026-11-17 LTS + `tla2tools.jar` (`660e7b331afbf572...`)
- **External paid API spend**: `$0.00`

## Scorecard Summary

| ID | Metric | Observed | Status | Limitation |
|---|---|---|---|---|
| H01 | False assurance | 0/24 false assurances | **passed** | — |
| H02 | Scope isolation | 0/12 leaks across branch and worktree pairs | **passed** | — |
| H03 | Migration integrity | accounted=25/25, protected=7/7, mutation=0, repeat_dupes=0 | **passed** | — |
| H04 | Requirement fidelity | 24/24 (100.0%), lost_exceptions=0 | **passed** | Tested on synthetic structured contract-1 conversation fixtures; live LLM host extraction fidelity requires field validation. |
| H05 | Hypothetical safety | 0/24 hypotheticals/guesses promoted | **passed** | — |
| H06 | Writer coverage | accounted=8/8 (100%), supported_resolved=7/7 (100.0%) | **passed** | — |
| H07 | Freshness | 24/24 (100.0%) | **passed** | — |
| H08 | First useful context | p50=657.0ms, p95=685.7ms across 20 cold starts (20/20 valid source pointers, 0 model calls) | **passed** | — |
| H09 | Warm retrieval | p50=120.0ms, p95=159.4ms across 100 CLI pulls (10,000 files, 1,000 claims, 5 dirty; useful=100/100) | **failed** | p95=159.4ms exceeded 100ms target on this machine; correctness preserved. |
| H10 | Automatic inference | provider_requests=0, checker_launches_on_reads=0 | **passed** | Extra host output tokens are null/unmeasured because no live external LLM host was billed. |
| V01 | Cold-session rule retrieval | overall=30/30 (100.0%), cross_file=10/10 (100.0%) | **passed** | Evaluated across 40 frozen deterministic CLI tasks on synthetic + holdout fixtures. |
| V02 | Precision at five | precision@5=41/41 (100.0%), empty_tasks_clean=10/10 | **passed** | — |
| V03 | Unexpected regressions | — | **blocked** | Requires live multi-arm coding-agent edit runs (Arm A vs B vs C) across >=20 constraint-sensitive tasks with blind grading; paid LLM API calls are disabled by build policy. |
| V04 | Added value of formal modeling | — | **blocked** | Requires matched Arm C vs Arm B live coding-agent runs across >=20 edits; paid LLM API calls are disabled by build policy. |
| V05 | Model yield | 10/10 eligible behaviors yielded parseable, non-vacuous, source-mapped models via real SANY/TLC | **passed** | — |
| V06 | Known violation sensitivity | 10/10 violating mutations caught with TLC witnesses (including 2-Hold example) | **passed** | — |
| V07 | Harmless-edit reuse | 40/40 (100.0%) preserved model_digest with 0 regeneration | **passed** | — |
| V08 | Incremental economics | incremental=11/50 TLC runs (33801ms CPU) vs full_rebuild=50/50 (~222850ms CPU); reduction=78.0%; host_tokens=null (0 paid calls) | **passed** | Provider token counters are null because V2 uses 0 paid LLM calls by default; reported local checker run & CPU savings. |
| V09 | Time to new model | p50=1.85s, p95=2.24s across 20 real SANY+TLC runs (host_inference=0s) | **passed** | — |

## Redacted Walkthrough Artifacts (Controlled Messy Fixture)

### Before Discussion (bg_importer.py)
- Items returned: `0` (no invented intent)
- Coverage gaps surfaced: `['unresolved_writer:symbol:admin_dynamic.py::dynamic_override->field:sql.seat_pools']`

### Cold-Session Context Retrieval on `bg_importer.py` (without mentioning holds)
```json
{
  "claim_id": "booking.capacity",
  "version": 1,
  "kind": "rule",
  "wording": "Pending holds and confirmed bookings together must never exceed capacity.",
  "scope": "ordinary booking pool, measured in seats",
  "exception": "Staff previews use a separate pool.",
  "authority": "user_stated",
  "state": "active",
  "pinned": false,
  "symbols": [
    "booking_service.py::confirm",
    "booking_service.py::hold",
    "booking_service.py::release",
    "sql_repo.py::reserve_ordinary_seat"
  ],
  "files": [
    "booking_service.py",
    "sql_repo.py"
  ],
  "evidence": [
    {
      "id": "ev_f60fe561cec14057b8aea84d6cd777b0",
      "kind": "user",
      "origin": "turn:founder.1",
      "source_digest": "c9cac8b32ae730ab38d33b5b99b753b6dd9532a9fb2f48378976cf284c437d97",
      "excerpt": "Pending holds count too. Staff previews are exempt.",
      "relation": "supports"
    }
  ],
  "model_status": {
    "stage": "model",
    "generation": 1,
    "current": true,
    "verdict": "counterexample",
    "model_digest": "459f7d6caeb73fb9a5f281ae3a55b8f29ad74d4037294a955cb0e1ead9ac8fd7"
  },
  "trace_status": null,
  "evidence_summary": "Incomplete writer coverage (1 unresolved). Current model assurance suspended.",
  "establishes_impl_behavior": false,
  "witness": {
    "initial_state": {
      "confirmed": "0",
      "pending": "0",
      "steps": "0"
    },
    "partial_search": true,
    "source_bindings": {
      "Confirm": {
        "action": "Confirm",
        "binding": "booking_service.py::confirm",
        "path": "booking_service.py"
      },
      "Hold": {
        "action": "Hold",
        "binding": "booking_service.py::hold",
        "path": "booking_service.py"
      },
      "Release": {
        "action": "Release",
        "binding": "booking_service.py::release",
        "path": "booking_service.py"
      }
    },
    "steps": [
      {
        "delta": {
          "confirmed": {
            "now": "0",
            "was": null
          },
          "pending": {
            "now": "0",
            "was": null
          },
          "steps": {
            "now": "0",
            "was": null
          }
        },
        "header": "<Initial predicate>",
        "state": {
          "confirmed": "0",
          "pending": "0",
          "steps": "0"
        },
        "step": 0
      },
      {
        "delta": {
          "pending": {
            "now": "1",
            "was": "0"
          },
          "steps": {
            "now": "1",
            "was": "0"
          }
        },
        "header": "<Next line 31, col 8 to line 33, col 28 of module Booking>",
        "state": {
          "confirmed": "0",
          "pending": "1",
          "steps": "1"
        },
        "step": 1
      },
      {
        "delta": {
          "pending": {
            "now": "2",
            "was": "1"
          },
          "steps": {
            "now": "2",
            "was": "1"
          }
        },
        "header": "<Next line 31, col 8 to line 33, col 28 of module Booking>",
        "state": {
          "confirmed": "0",
          "pending": "2",
          "steps": "2"
        },
        "step": 2
      }
    ],
    "violated_property": "BookingCapacity"
  },
  "disputes": [],
  "unresolved_writers": [
    "symbol:admin_dynamic.py::dynamic_override->field:sql.seat_pools"
  ],
  "snapshot": "aebfab49737861d36fdad0df2044922b"
}
```

### Compiled TLA+ Specification (Generated Automatically from AST + Founder Rule)
```tla
---------------------------- MODULE Booking ----------------------------
EXTENDS Naturals
CONSTANTS capacity
VARIABLES confirmed, pending, steps
vars == <<confirmed, pending, steps>>

Init ==
    /\ confirmed = 0
    /\ pending = 0
    /\ steps = 0

\* binding: booking_service.py::confirm
Confirm ==
    /\ (pending > 0)
    /\ confirmed' = (confirmed + 1)
    /\ pending' = (pending - 1)

\* binding: booking_service.py::hold
Hold ==
    /\ (confirmed < capacity)
    /\ pending' = (pending + 1)
    /\ UNCHANGED confirmed

\* binding: booking_service.py::release
Release ==
    /\ (pending > 0)
    /\ pending' = (pending - 1)
    /\ UNCHANGED confirmed

Next ==
    \/ /\ steps < 2
       /\ (Confirm \/ Hold \/ Release)
       /\ steps' = steps + 1
    \/ UNCHANGED vars

TypeOK ==
    /\ confirmed \in 0..3
    /\ pending \in 0..3
    /\ steps \in 0..2

\* claim: booking.capacity v1
BookingCapacity == ((confirmed + pending) <= capacity)

StepTaken == steps > 0
NoStepReached == ~StepTaken

Spec == Init /\ [][Next]_vars
========================================================================
```

### TLC Counterexample Witness (Two-Hold Violation)
```json
{
  "initial_state": {
    "confirmed": "0",
    "pending": "0",
    "steps": "0"
  },
  "partial_search": true,
  "source_bindings": {
    "Confirm": {
      "action": "Confirm",
      "binding": "booking_service.py::confirm",
      "path": "booking_service.py"
    },
    "Hold": {
      "action": "Hold",
      "binding": "booking_service.py::hold",
      "path": "booking_service.py"
    },
    "Release": {
      "action": "Release",
      "binding": "booking_service.py::release",
      "path": "booking_service.py"
    }
  },
  "steps": [
    {
      "delta": {
        "confirmed": {
          "now": "0",
          "was": null
        },
        "pending": {
          "now": "0",
          "was": null
        },
        "steps": {
          "now": "0",
          "was": null
        }
      },
      "header": "<Initial predicate>",
      "state": {
        "confirmed": "0",
        "pending": "0",
        "steps": "0"
      },
      "step": 0
    },
    {
      "delta": {
        "pending": {
          "now": "1",
          "was": "0"
        },
        "steps": {
          "now": "1",
          "was": "0"
        }
      },
      "header": "<Next line 31, col 8 to line 33, col 28 of module Booking>",
      "state": {
        "confirmed": "0",
        "pending": "1",
        "steps": "1"
      },
      "step": 1
    },
    {
      "delta": {
        "pending": {
          "now": "2",
          "was": "1"
        },
        "steps": {
          "now": "2",
          "was": "1"
        }
      },
      "header": "<Next line 31, col 8 to line 33, col 28 of module Booking>",
      "state": {
        "confirmed": "0",
        "pending": "2",
        "steps": "2"
      },
      "step": 2
    }
  ],
  "violated_property": "BookingCapacity"
}
```

### Disagreement / Version Diff
```json
{
  "versions": [
    {
      "version": 1,
      "state": "active",
      "pinned": false
    },
    {
      "version": 2,
      "state": "disputed",
      "pinned": false
    }
  ],
  "disputes": [
    {
      "scope_id": "42dd27c366c6b1130878e8a3",
      "claim_a": "booking.capacity",
      "version_a": 1,
      "claim_b": "booking.capacity",
      "version_b": 2,
      "reason": "One seat remains and another user has a pending hold. Can I reserve it?",
      "resolved": 0,
      "created_at": 1798423821559
    }
  ]
}
```

## Remaining Field-Validation Checks (Blocked Locally)

1. **V03 & V04**: Execute matched Arm A (source only), Arm B (V2 memory without models), and Arm C (full V2) live coding-agent runs across >=20 constraint-sensitive tasks with blind grading.
2. **External maintainer interview**: Run the Section 10.2 walkthrough with an independent owner on a permissioned existing repository.
3. **Live Codex CLI session**: Re-verify `.codex/hooks.json` inside an installed Codex CLI host (`codex` binary not present on this machine).
