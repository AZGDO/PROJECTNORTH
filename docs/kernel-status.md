# Kernel status and parallel subsystem map

Snapshot: commit `50fc042a602e86c6ffd937131de1e4bbc80c560d` on 2026-12-06.
The authoritative live implementation state remains `analysis/compatibility-matrix.toml` plus the linked specs in `analysis/specs/`; this document is a coordination snapshot, not a compatibility claim. Regenerate mechanical counts with:

```sh
python scripts/report_status.py
python scripts/report_status.py --format json
```

## Current verdict

PROJECTNORTH is in a **partial L0 / early L1 transition**, not merely "below L0": the UEFI/QEMU proof boots, exits boot services, initializes CPU tables and controlled paging, exercises interrupts, ring3 syscall/sysret transitions, blocking waits, memory operations, objects, registry/file/token/query paths, and ends in controlled bugcheck evidence.

It is **not yet full L0** because SMP startup, production IRQL/DPC/APC semantics, production scheduler policy, a complete kernel virtual layout, a PFN database, production interrupt objects, complete exception/bugcheck infrastructure, and real user-thread scheduling are missing or proof-scoped. It is not L2 driver-capable, not L3 Windows-system-process bootable, and nowhere near L4/L5 parity.

No component is `black-box-pass`, `driver-pass`, or `parity-claimed`. No 1:1 subsystem parity claim and no 100x performance claim is currently supported.

## Validation snapshot

At the snapshot commit:

- `python scripts/validate_repo.py` passed.
- `cargo fmt --all -- --check` passed.
- `cargo clippy --workspace --all-targets -- -D warnings` passed.
- `cargo test --workspace` passed all 316 host tests with Rust 1.100.1 (`stable-x86_64-pc-windows-gnu` on the Windows session machine).
- `python scripts/run_boot_proof.py --timeout 35` passed in WSL2 Ubuntu with QEMU 8.2.2, OVMF, and mtools. This validates the committed bare-metal proof only; QEMU TCG timing remains emulation-domain evidence.

## Mechanical inventory

| Metric | Snapshot value | Interpretation |
|---|---:|---|
| Matrix components | 25 | 4 `implemented`, 11 `partial`, 10 `missing` |
| Behavioral specs | 179 | 175 `specified`, 2 `draft` |
| NT syscall inventory | 489 | versioned number inventory only |
| Syscall names appearing in specs | 124 (25.4%) | names/spec slices, not complete implementations |
| Specs mechanically marked narrow | 71 | narrow validation or narrow semantics |
| Specs mechanically marked foundation | 90 | infrastructure/foundation slices |
| Specs citing Windows build 20348 evidence | 97 | useful probes, but not the declared 24H2/Server 2025 target-lock evidence |
| Rust source / host test attributes | 49,825 lines / 318 | mechanical count, not proof depth |

Evidence quality is still thin: 154 of 179 specs are low confidence, 102 are black-box class, 53 are inference class, and no spec is high confidence. The black-box corpus is valuable, but much of it was collected on build 20348 rather than the declared target builds. The correct interpretation is "many narrow behavioral probes exist", not "a quarter of the syscall surface is compatible".

The four `implemented` matrix components are deliberately scoped internal infrastructure (`uefi-boot-foundation-proof`, `nt-core-primitives`, `x64-feature-inventory`, and `mm-physical-frame-allocator`). They are not NT manager parity claims.

## Subsystem status

| Area | What exists now | Main blockers before the next level |
|---|---|---|
| Boot / handoff | UEFI boot proof, memory-map validation, ACPI/MADT discovery, serial evidence | production loader payload, boot-driver/registry handoff, exact kernel layout, hardware matrix |
| x64 HAL / CPU | CPUID inventory, GDT/TSS/IDT, controlled paging, APIC/HPET timer proofs, syscall/sysret path | x2APIC/SMP startup, interrupt objects/routing, mitigation policy, ACPI namespace, DMA/MSI, production clock policy |
| Ke/Ki nucleus | fixed-capacity scheduler/dispatcher objects, timer/wait infrastructure, preemption and honest proof blocking waits | production IRQL semantics, APC/DPC, SMP races, priority/affinity/group behavior, complete context switching and bugcheck machinery |
| Ex/RTL | matrix state is `missing`; only low-level pieces exist elsewhere | executive initialization, pool tags/lookaside/work items, driver RTL surface, quotas, verifier-facing behavior |
| Ob | fixed-capacity object lifetime, handle table, namespaces, events/semaphores/mutants/timers and narrow object syscalls | real type objects, exact handle semantics, object callbacks, namespace parse procedures, quotas, auditing, concurrency-safe lifetime/reuse |
| Se | SID/ACL parsing, narrow access-check/token/security-descriptor behavior | complete tokens/privileges/impersonation/integrity/mandatory policy, exact access-check ordering, audit integration |
| Mm | physical frame allocator, paging primitives, sparse virtual memory, sections/views, kernel pool foundation | PFN database/page states, VADs, working sets, commit/quota model, pagefile/cache integration, copy-on-write, production fault policy |
| Ps | fixed-capacity process/thread state, process-local handles, PE32+ image layout/relocation/import/mapping pieces | real thread contexts and user-mode bootstrap, process/thread creation ABI, jobs/silos, notifications, tokens, exact rundown semantics |
| Io | fixed-capacity IRP/device-stack/pending-completion foundation plus narrow in-memory file/device syscall slices | driver/device/file objects, MDLs and buffering methods, completion routines/cancellation races, PnP/power, driver loading and real device stacks |
| Cm | fixed-capacity normalized in-memory key/value tree and narrow registry syscall slices | hive binary format read/write, security/callbacks/transactions/volatile keys/notifications/object integration |
| Cc, ALPC, ETW/WMI, KTM/CLFS, Dbgk/Kd, WHEA, verifier | matrix state is `missing` | inventory/specification first; implementation before core dependencies would be speculative |
| Performance | measurement methodology, one Windows baseline probe, QEMU cycle marker infrastructure | exact target baseline environment, North/Windows same-topology harness, benchmark manifests, raw artifact retention, statistically valid comparisons |

## Active-mainline conflict map

The existing user-launched PROJECTNORTH implementation session is actively pushing direct syscall milestones to `main`. In the measured 50-commit window `09e00d9..50fc042`:

| File | Commits touching it | Ownership implication |
|---|---:|---|
| `crates/north-boot/src/lib.rs` | 48 | active syscall/proof lane |
| `analysis/evidence/NT-BOOT-0002-qemu-proof.txt` | 48 | active syscall/proof lane |
| `crates/north-core/src/system_calls.rs` | 46 | active syscall/proof lane |
| `scripts/run_boot_proof.py` | 42 | active syscall/proof lane |
| `analysis/compatibility-matrix.toml` | 46 | active syscall/proof lane |

`origin/devin/1796418766-nt-kernel-foundations` is fully merged and has no unique commits; `main` was 255 commits ahead of it at the earlier branch inspection. There is no independent implementation branch currently carrying unmerged kernel work.

Parallel work must therefore avoid the files above until explicitly coordinated. `crates/north-core/src/system_calls.rs` is already a conflict magnet of roughly twelve thousand lines; splitting it is desirable, but that refactor itself must be scheduled with the active syscall lane rather than started as an independent side branch.

## Parallelizable workstreams

These lanes are ordered by dependency and conflict safety. "Owned surface" means the files a lane may normally edit; every lane still needs a final rebase because the active lane updates shared matrix/evidence files frequently.

| Priority | Lane | Owned surface | First concrete deliverable | Coupling / conflict risk |
|---|---|---|---|---|
| P0 | Target lock, provenance, and inventory compiler | `docs/targets.toml`, inventory/classification scripts, new analysis schema files | exact 24H2/Server 2025 media/build/hash/update/VM topology record, provenance decisions, and syscall owner/state inventory consumed by validation | Very low code conflict; highest unblock value because 97 specs currently cite non-target build 20348 evidence |
| P0 | Differential test and benchmark harness | `scripts/`, new `north-testkit` / `north-bench` crate or host tools, `docs/testing.md`, `docs/performance.md` | reproducible Windows-baseline runner plus QEMU/North runner that emits versioned manifests and normalized artifacts for one already-implemented syscall and one object operation | Very low implementation conflict; required before credible parity or 100x claims |
| P1 | Executive/runtime foundation (`north-ex`) | new `crates/north-ex`, workspace manifest, new specs/tests | host-testable nonpaged/paged pool, pool tags, lookaside behavior, work items, and first RTL support surface with explicit divergence from current `north-mm` pool internals | Low; can avoid `system_calls.rs` entirely until integration |
| P1 | HAL/SMP/kernel nucleus productionization | `crates/north-hal-x64`, new `crates/north-ke` or isolated kernel modules | spec-first IRQL/dispatcher/DPC/APC model plus QEMU proof of two-CPU AP startup and IPI delivery | Medium; indispensable for full L0, but integration with scheduler/proof files needs coordination |
| P1 | Memory-manager production core | `crates/north-mm`, new specs/tests | PFN database/page-state model and kernel virtual-layout specification, followed by VAD/working-set host implementation | Medium; mostly isolated from syscall lane but central to later integration |
| P2 | I/O driver core and null test driver | `crates/north-io`, new test-driver/support files | driver/device/file object model, MDL/buffering semantics, completion routines, cancellation race model, and a controlled null-device test | Medium-high; active lane adds narrow file syscalls, so integration must be deferred or coordinated |
| P2 | Registry hive format | `crates/north-cm`, new parser/writer specs/tests | read-only `regf` parser fixture tests, then controlled write path and security/callback design | Low-medium; current syscall lane mostly uses the in-memory registry shim |
| P2 | Object/security production model | new `north-ob`/`north-se` crates or isolated modules, new specs/tests | dynamic object type/lifetime/handle-table prototype plus token/access-check state machine with concurrency tests | High at integration time because active syscall lane owns narrow object/token syscall behavior |
| P2 | Process/user bootstrap | `crates/north-ps`, isolated boot/process modules | specification and host prototype for initial user thread context, process creation ordering, and `smss.exe` dependency inventory | High dependency coupling; not a first parallel implementation lane |
| P3 | ALPC/ETW/KTM/PnP/Power inventories | specs, inventory scripts, docs | behavior inventory and dependency matrix only | Low conflict, but implementation now would outrun prerequisites |

## Recommended immediate orchestration

The active syscall/proof lane should continue uninterrupted: it is producing narrow target-numbered evidence quickly, but at the cost of touching shared proof and syscall files in nearly every commit.

For the next manually launched free Windows session, use the **target lock + differential/benchmark harness** lane first. It is the safest parallel lane and directly addresses the two largest evidence weaknesses: non-target probe builds and the absence of a reproducible same-topology Windows/North comparison harness.

After that, prioritize in this order:

1. `north-ex` foundation, because it is genuinely independent and required by every driver-facing subsystem.
2. HAL/SMP/kernel-nucleus productionization, because full L0 cannot be claimed without it.
3. memory-manager production core, because process, cache, section, and driver correctness all depend on it.
4. I/O driver core or registry hive format, depending on whether the immediate goal is driver compatibility or boot configuration correctness.

Object/security and process bootstrap are critical, but they are poor first parallel lanes while the active syscall lane is editing narrow object/token/process syscall behavior every few minutes. Start them as spec/inventory work or wait for a coordinated integration window.

## Branch and integration discipline for parallel lanes

- Use separate feature branches and pull requests; do not push parallel lanes directly to `main`.
- Rebase frequently because the active lane advances `main` several times per hour.
- Do not edit `system_calls.rs`, `north-boot/src/lib.rs`, `run_boot_proof.py`, or boot-proof evidence except in the active syscall/proof lane.
- Keep subsystem logic host-testable in isolated crates/modules before integrating it into the syscall/proof path.
- Update the compatibility matrix only at PR completion after a fresh rebase; otherwise every parallel lane will conflict with the active lane.
- Every lane must add or update behavior specs before implementation and must state exact uncertainty. Mechanical spec coverage is not parity evidence.
- Black-box evidence must move from build 20348 convenience probes to the exact locked 24H2/Server 2025 target profile before claims can advance beyond low confidence.

## Performance position

The only current performance evidence is methodology plus a narrow `NtQuerySystemTime` baseline: Windows build 20348 measured a median of 171.432 cycles / 71.46 ns per syscall, while the North value is a QEMU TCG cycle marker explicitly unsuitable for cross-host comparison. There is no valid speedup ratio.

The first credible performance milestone is not an optimization. It is a harness that runs the same operation on exact-target Windows and North under the same VM topology, preserves correctness evidence, records raw artifacts, and reports variance. Until then every performance statement should remain "not yet measured".
