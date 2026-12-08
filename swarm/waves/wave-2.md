# Wave ledger

Waves are rolling batches of launched swarm agents. The formal backlog lives in
`swarm/queue/` (554 items as of the last seeding run); this ledger records what
was actually launched by title, so duplicate work is never dispatched.

Launched briefs are written ad hoc by the orchestrator; the queue numbering is
generated later by `scripts/swarm_seed.py` and is authoritative for backlog
state. Match rows here to queue items by title, not by any label in the brief.

## Wave 2 - 2026-12-08

16 agents launched in parallel against the committed orchestration baseline.
Each runs in its own git worktree, full access, and leaves changes uncommitted
for orchestrator review.

| # | Area | Role | Title |
|---|---|---|---|
| 1 | mm | implement | Pool allocator property tests (no overlap, alignment, reuse) |
| 2 | mm | implement | Address-space range model tests |
| 3 | ob | implement | Handle-table generation/reuse stress tests |
| 4 | ke | implement | Scheduler determinism model tests |
| 5 | ke | implement | Multiwait interleaving tests |
| 6 | alpc | spec | ALPC message envelope behavioral spec |
| 7 | ps | implement | Malformed PE image-loader tests |
| 8 | io | implement | IRP state-machine spec and host tests |
| 9 | abi | implement | 489-entry syscall inventory classification matrix |
| 10 | se | implement | Access-check matrix tests |
| 11 | io | implement | File object lifetime tests |
| 12 | hal | implement | Paging structure property tests |
| 13 | ke | spec | Validation-order spec extraction |
| 14 | ob | spec | Black-box probe observations into specs |
| 15 | ps | implement | Section view lifetime tests |
| 16 | ke | implement | Preemptive scheduler model tests |

## Wave 1 - 2026-12-08

| # | Area | Role | Title |
|---|---|---|---|
| 1 | performance | bench | north-bench crate (manifest + statistics) |
| 2 | performance | implement | CI fast toolchain (sccache, nextest, lld) |
| 3 | cm | spec | Registry hive (regf) format spec |
| 4 | ob | spec | Object namespace lookup/lifetime spec |

## Concurrency note

This machine has 12 CPUs and 16 GiB of memory. Each live agent is a real
process with its own compiler work, so at most ~20 run concurrently; 500
simultaneous agents is not physically possible here. The system is built for
hundreds of agents *across waves*: the queue holds 554 items and the next wave
dispatches as completions arrive. The orchestration catalog allows batches of
up to 20 threads on the Factory Droid provider, which also offers multiple
models (SubQ Savant, Fable, Opus, Auto) that can be assigned per item.
