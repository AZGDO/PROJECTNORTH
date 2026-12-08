# Swarm orchestration

This directory is the machine-readable work queue for multi-agent development on
PROJECTNORTH. The queue is authoritative; prose reports explain it.

## Model

Each **work item** is one bounded change an agent can complete and verify
independently:

- one registry key operation family, one syscall validation path, one pool
  benchmark, one probe conversion, one spec;
- small enough to finish in one agent session;
- large enough to produce evidence (code, tests, matrix update).

Work items reference matrix IDs and spec IDs so progress maps onto
`analysis/compatibility-matrix.toml` rather than vague component names.

## Roles

| Role | Writes | Must not |
|---|---|---|
| `spec` | `analysis/specs/*.toml`, evidence notes | write implementation code for a binary it inspected |
| `implement` | Rust sources, tests | invent behavior without spec or black-box evidence |
| `verify` | probe scripts, test evidence, matrix updates | change implementation to make its own test pass |
| `bench` | benchmark harness and artifacts | claim a speedup below the `docs/performance.md` evidence standard |
| `review` | review notes | merge unreviewed decompiler-derived behavior |

Clean-room separation (`AGENTS.md` section 3) is enforced by work-item
dependencies: an `implement` item that needs decompiler-derived knowledge depends
on a `spec` item, not on the analysis itself.

## Work item schema

See `schema.md`. Queue files live in `queue/` as one TOML file per item.

## Dispatch

`scripts/swarm.py` validates the queue, resolves dependencies, and generates
ready-to-run agent prompts for ready items. It never talks to a model itself;
the orchestrator (a Droid session) launches agents with the native Task tool or
`delegate_task` and records their status back in the queue.

## Status transitions

```
todo -> ready -> in-progress -> review -> done
                 \-> blocked (needs a dependency or user decision)
                 \-> failed  (agent reported failure; retry or re-scope)
```

A `done` item must cite its evidence: changed files, tests run, and the matrix
state it justifies.
