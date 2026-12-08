# Wave ledger

Waves are rolling batches of launched swarm agents. The formal backlog lives in
`swarm/queue/`; this ledger records what was actually launched, so duplicate
work is never dispatched and completions can be traced back.

## Wave 2 - 2026-12-08

Launched in parallel against the committed orchestration baseline. Each agent
runs in its own git worktree, full access, and leaves changes uncommitted for
orchestrator review.

| Item | Area | Role | Brief |
|---|---|---|---|
| WI-0005 | mm | implement | Pool allocator property tests (no overlap, alignment, reuse) |
| WI-0006 | mm | implement | Address-space range model tests |
| WI-0007 | ob | implement | Handle-table generation/reuse stress tests |
| WI-0008 | ke | implement | Scheduler determinism model tests |
| WI-0009 | ke | implement | Multiwait interleaving tests |
| WI-0010 | alpc | spec | ALPC message envelope behavioral spec |
| WI-0011 | ps | implement | Malformed PE image-loader tests |
| WI-0012 | io | spec | IRP state-machine spec + host tests |
| WI-0013 | abi | implement | 489-entry syscall inventory classification matrix |
| WI-0014 | se | implement | Access-check matrix tests |
| WI-0015 | io | implement | File object lifetime tests |
| WI-0016 | hal | implement | Paging structure property tests |
| WI-0017 | ke | spec | Validation-order spec extraction for implemented syscalls |
| WI-0018 | ob | spec | Convert black-box probe observations into specs |
| WI-0019 | ps | implement | Section view lifetime tests |
| WI-0020 | ke | implement | Preemptive scheduler model tests |

## Wave 1 - 2026-12-08

| Item | Area | Role | Brief |
|---|---|---|---|
| WI-0001 | performance | bench | north-bench crate (manifest + statistics) |
| WI-0002 | performance | implement | CI fast toolchain (sccache, nextest, lld) |
| WI-0003 | cm | spec | Registry hive (regf) format spec |
| WI-0004 | ob | spec | Object namespace lookup/lifetime spec |

## Concurrency note

This machine has 12 CPUs and 16 GiB of memory. Each live agent is a real
process with its own compiler work, so at most ~20 run concurrently; 500
simultaneous agents is not physically possible here. The system is built for
hundreds of agents *across waves*: the queue can hold 500+ items and the next
wave dispatches as completions arrive.
