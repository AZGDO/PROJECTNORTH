# Progress log

Chronological record of what landed and what is known to be incomplete.
Machine-readable state is authoritative: `analysis/compatibility-matrix.toml`
for component state, `swarm/queue/` for backlog, `analysis/specs/` for specs.

## 2026-12-08 - swarm waves 1-4

### Orchestration infrastructure

- `swarm/` work queue: schema, README, 554 seeded work items, wave ledgers.
- `scripts/swarm.py`: validate, ready-list, prompt generation, status updates.
- `scripts/swarm_seed.py`: idempotent queue expansion from the spec/crate
  inventory (verify item per spec, bench item per crate, hardening item per
  module).
- Fast toolchain: sccache (opt-in via `RUSTC_WRAPPER`), cargo-nextest, lld in
  CI; documented in `docs/toolchain-speed.md`.
- `docs/benchmarks.md` benchmark inventory, required by the validator.
- `scripts/relocate_temp.ps1` for moving `%TEMP%` to E: (contents relocated;
  junction swap needs a shell outside the running session).

### Integrated agent and direct work

| Area | Work | Evidence |
|---|---|---|
| north-mm | Pool allocator property tests (bounds, alignment, reuse, 10k-op accounting) | north-mm suite |
| north-core | Scheduler model tests (FIFO, priority preemption, 1000-step shadow model) | north-core suite |
| north-core | Handle-table generation/reuse stress (4000-step churn) | north-core suite |
| north-core | Namespace and multiwait interleaving tests (direct) | north-core suite |
| north-core | Executive-sync wait-list stress (semaphore + mutant LCG) | north-core suite |
| north-core | Dispatcher state machine + shadow-model LCG | north-core suite |
| north-core | Port request/reply correlation (wrong id, double reply, close, LCG) | north-core suite |
| north-core | LPC connection lifecycle (FIFO accept, rollback, refusal, baselines) | north-core suite |
| north-core | File object lifetime (duplicate close, stale handles, 500-op churn) | north-core suite |
| north-hal-x64 | Paging property tests (alias-free, page sizes, permissions) | north-hal-x64 suite |
| north-hal-x64 | Context ABI layout tests | north-hal-x64 suite |
| north-mm | Virtual-memory region state machine (direct) | north-mm suite |
| north-ps | Section view lifetimes, suspend/resume semantics, image mapping | north-ps suite |
| north-ps | Image relocation overflow/edge cases | north-ps suite |
| north-abi | 489-entry syscall manager classification (400 prefix rules) | north-abi suite |
| north-cm | Registry tree stress (deep paths, case modes, LCG vs reference model) | north-cm suite |
| north-kernel | Boot-handoff range/overlap validation + `BootMemorySnapshot` (direct) | north-kernel suite |
| specs | NT-OB-0046..0051 namespace/lifetime; NT-CM-0027/0028 regf + log; NT-KE-0110 SSDT entry | validator |
| specs | Independent verification of NT-MM-0001: all 6 requirements hold | `analysis/evidence/NT-MM-0001-verification.md` |
| benches | north-bench crate; north-core primitive benchmark | `docs/benchmarks.md` |

### Known gaps recorded by the work itself

- `nt_create_file` does not drop the creator's reference after a successful
  handle open (unlike `nt_create_event`): file objects can outlive their last
  handle. Tests compensate explicitly; the fix belongs in `system_calls.rs`.
- `FileStore` has no delete-on-close: named entries persist after the last
  handle closes until an explicit delete.
- `north-boot` close bookkeeping calls `note_close` per handle, not per last
  handle.
- The relocation mapper applies fixups inside image gaps (it only bounds-checks
  against `size_of_image`), and a copy-phase failure does not roll back
  mappings (tracked by NT-PS-0009).
- `boot_memory_descriptors` returns `Ok(&[])` for a zero-descriptor handoff;
  rejection happens later in `memory_map_stats`. Pinned by test.
- A `Reserved` descriptor nested inside `Usable` memory is allocatable; the
  boot path splits usable ranges so this does not occur in practice.
- `free` accepts a superset spanning several frame allocations.

### Not done

- No Windows baseline exists on this machine, so there is no speedup claim;
  all benchmarks are host-only, labeled no-claim.
- QEMU is not installed here, so boot-proof-dependent items could not run.
- Parity: every major subsystem is still `partial` or `missing` in the
  compatibility matrix (PnP, power, ETW, KTM/CLFS, cache manager, debugging
  infrastructure, WHEA, verifier). No 1:1 parity claim is possible.
