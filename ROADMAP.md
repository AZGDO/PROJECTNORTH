# PROJECTNORTH roadmap

This roadmap is ordered by dependency, not by wishful chronology. Dates are deliberately absent: kernel parity is evidence-limited, and a roadmap that pretends otherwise produces false certainty.

The roadmap uses four gate types:

- **Spec gate**: a versioned behavioral specification exists with provenance.
- **Implementation gate**: Rust code implements the specified behavior.
- **Compatibility gate**: differential/black-box/driver evidence matches the Windows target.
- **Performance gate**: measured against the same-machine Microsoft baseline with reproducible artifacts.

## Phase 0 — governance, scope, corpus, evidence infrastructure

### 0.1 Target lock

- [ ] Select exact reference media/builds for Windows 11 24H2 and Server 2025 x64.
- [ ] Record build numbers, hashes, architecture, edition, update level, enabled mitigations, boot configuration, and VM hardware profile.
- [ ] Decide how Windows 11 25H2 delta tracking is represented without destabilizing the 24H2 baseline.
- [ ] Define whether initial parity includes Server-only features such as silos/containers and which console/host configurations are mandatory.

**Gate:** `docs/targets.toml` exists and every corpus artifact traces to it.

### 0.2 Legal/provenance policy review

- [ ] Review Microsoft symbol-server license terms for exact permitted use.
- [ ] Review WDK/SDK license terms for header-derived structure/interface facts.
- [ ] Review whether public PDB use is limited to debugging/testing PROJECTNORTH interoperability and record the decision.
- [ ] Establish contributor sign-off for the clean-room policy in `AGENTS.md`.

**Gate:** a written legal/provenance decision exists before binary-derived implementation begins.

### 0.3 Corpus acquisition without committing proprietary artifacts

- [ ] Build a local corpus layout for `ntoskrnl.exe`, `hal.dll`, `kdcom.dll`, boot applications, boot-critical drivers, `ntdll.dll`, `smss.exe`, and selected third-party drivers.
- [ ] Hash all inputs and store only hashes/metadata in git.
- [ ] Generate export inventories from PE export tables.
- [ ] Generate/import syscall inventories from j00ru's pinned `windows-syscalls` corpus; validate expected SHA-256 values.
- [ ] Record Microsoft public PDB availability and permitted-use decision separately from binary artifacts.

**Gate:** fresh checkout can reconstruct inventories without committing Microsoft binaries.

### 0.4 fast-decomp evidence pipeline

- [ ] Pin fast-decomp commit `b64727aded1f6bcd60d866de425a349978522f7b` or a reviewed newer commit.
- [ ] Add scripts for export/serve analysis of corpus binaries.
- [ ] Define evidence labels: `proven-machine-code`, `likely-heuristic`, `asserted`, `black-box-confirmed`.
- [ ] Create templates for behavioral specs, unknowns, divergence reports, and quirk records.
- [ ] Establish an implementation/spec separation checklist.

**Gate:** one small non-kernel binary can be inventoried end-to-end without copying pseudocode into implementation.

## Phase 1 — machine-readable NT compatibility inventory

### 1.1 Syscall inventory

- [ ] Import the 489-entry x64 NT syscall table for Server 2025 / Windows 11 25H2 as an external validation input.
- [ ] Classify syscalls by manager: Ob, Mm, Ps, Io, Cm, Se, Ex/Ke, ALPC, KTM, ETW/WMI, debugging, power, jobs/silos, misc.
- [ ] Record parameter count, stdcall-like register/stack marshalling facts, user/kernel probe requirements, information classes, and version deltas.
- [ ] Build a test matrix for success paths, invalid handles, invalid pointers, invalid access masks, malformed information classes, boundary lengths, and race/reuse behavior.

**Spec gate:** every syscall has `missing` state and an owner area in the matrix.

### 1.2 Kernel export inventory

- [ ] Extract export names/ordinals/forwarders from target `ntoskrnl.exe`, `hal.dll`, and boot-critical drivers.
- [ ] Cross-reference Geoff Chappell's export catalog (3,354 exports through Windows 10 2004) with current target exports.
- [ ] Classify documented WDK routines separately from undocumented exports.
- [ ] Build exact ABI layout inventory for driver-visible structures and callbacks.

### 1.3 Object/type inventory

- [ ] Inventory object types visible through user mode, debugging, and drivers: process, thread, token, event, mutant, semaphore, section, file, device, driver, key, job, partition, port, completion, timer, symbolic link, transaction, energy/power objects, ETW registration objects, and target-specific additions.
- [ ] For each type record creation/open/close/delete, access rights, namespace rules, object attributes, security behavior, callbacks, and lifecycle edges.

### 1.4 Semantic behavior inventory

- [ ] Inventory IRQL rules, preemption constraints, wait rules, dispatcher object behavior, APC/DPC ordering, thread priority/affinity/group interactions, object signaling, handle inheritance, object auditing, and bugcheck cases.
- [ ] Inventory boot initialization ordering and phase dependencies.

**Gate:** all later implementation tasks point to matrix IDs rather than vague component names.

## Phase 2 — host-side foundations

### 2.1 Shared `no_std` core

- [ ] Implement fixed-width NT scalar types, NTSTATUS/severity encoding, object attributes, Unicode string representations, large integer/time types, access masks, and ABI helper traits.
- [ ] Add compile-time layout assertions and endian-safe serialization.
- [ ] Port/reuse applicable parser discipline from chily: allocation-free, caller-buffer-oriented, malformed-input-safe.

### 2.2 Specification compiler/checker

- [ ] Add machine-readable spec schema (`analysis/specs/*.toml` or equivalent).
- [ ] Validate evidence references, owner area, status, test coverage, implementation links, and uncertainty.
- [ ] Generate human docs and implementation coverage reports from the matrix.

### 2.3 Test harness

- [ ] Build Windows baseline runner: controlled VM, serial/WinDbg/ETW capture, syscall test driver/application, deterministic reset snapshots.
- [ ] Build PROJECTNORTH runner under QEMU with gdbstub and serial tracing.
- [ ] Implement artifact comparison tooling tolerant of approved nondeterminism (addresses, timestamps) only.

## Phase 3 — x86-64 hardware nucleus and HAL foundation

This phase is the actual kernel bootstrap. It intentionally precedes high-level NT semantics.

### 3.1 Boot handoff

- [ ] Reuse or port chily's UEFI/boot-chain components where licenses and architecture permit.
- [ ] Define NORTHBOOT handoff block analogous to NT loader kernel handoff requirements but tailored to North internals.
- [ ] Load kernel image, initial registry/system hive data, boot driver list, memory map, ACPI/UEFI/graphics/console configuration.
- [ ] Establish serial/debug output before any complex subsystem.

**Compatibility gate:** boot reaches a controlled `KiSystemStartup`-equivalent in QEMU with deterministic serial checkpoints.

### 3.2 CPU architecture layer

- [ ] GDT/IDT/TSS per CPU.
- [ ] Interrupt/trap/exception entry and exit.
- [ ] syscall/sysret and sysenter-independent x64 native syscall path.
- [ ] CR3/CR4 control, NX, SMEP/SMAP where available, PCID/INVPCID, xsave/xrstor, FPU/SSE/AVX state.
- [ ] APIC/x2APIC, IPIs, timer calibration, TSC/deadline/invariant TSC policy.
- [ ] CPU feature/mitigation inventory and errata handling.

### 3.3 HAL ABI nucleus

- [ ] Implement hardware abstraction internally in Rust.
- [ ] Define boundary for Hal routines needed by kernel and drivers.
- [ ] ACPI enumeration hooks, interrupt routing, MSI/MSI-X, DMA abstraction, timer/clock services.
- [ ] Multi-processor startup and per-processor control blocks.

**Compatibility gate:** interrupts, exceptions, timer, SMP startup, syscall entry, and controlled bugcheck paths pass host/VM tests.

## Phase 4 — kernel nucleus (`Ke/Ki`)

### 4.1 IRQL and dispatcher model

- [ ] Implement IRQL state machine and validation.
- [ ] Implement dispatcher object model, wait blocks, signaling, and wake ordering.
- [ ] Implement spinlocks, queued spinlocks, mutexes, events, semaphores, timers, gates, resources, fast mutexes, push locks, rundown protection.
- [ ] Validate memory ordering and preemption semantics on SMP stress tests.

### 4.2 Scheduler

- [ ] Thread states, priorities, dynamic boosts, quantum, affinity, ideal processor, processor groups, NUMA placement.
- [ ] Context switching with complete FPU/vector state and kernel/user transition correctness.
- [ ] DPCs, APCs, deferred ready threads, idle loop, power-aware idle.
- [ ] Priority inversion/aging semantics required by target behavior.

### 4.3 Exception/trap/debug foundation

- [ ] Kernel bugcheck infrastructure, crash dump hooks, blue-screen-equivalent diagnostics, stack walking.
- [ ] Kernel debugger transport abstraction and kdcom-compatible behavior where required.
- [ ] user-mode exception dispatch interface, debug objects/events, Dbgk behavior.

**Compatibility gate:** synthetic thread/sync/syscall test suite matches target traces; deliberate fault injection produces correct bugcheck classes and no silent corruption.

## Phase 5 — executive/runtime foundation (`Ex`, RTL)

- [ ] Executive initialization phases.
- [ ] Nonpaged/paged pool allocators, pool tags, lookaside lists, NX pool policy, quota/charging semantics.
- [ ] Worker threads/work items.
- [ ] Executive timers, callbacks, interlocked lists, atomics, UUID/time conversion, string handling, bitmaps, compression primitives.
- [ ] Runtime support APIs required by drivers: RTL memory/string/list/table/AVL/splay/compressed forms.
- [ ] Safe integer/string behavior compatible with WDK contracts.

**Performance focus:** pool allocation/free, lookaside behavior, interlocked operations, list/table operations. Establish first serious hot-path benchmarks here.

## Phase 6 — memory manager (`Mm`)

### 6.1 Physical memory core

- [ ] Physical memory descriptors, PFN database-equivalent, page states, reference/share counts.
- [ ] NUMA nodes, memory zones, large pages, hotplug-facing abstractions.
- [ ] Page frame allocation, zeroing, standby/modified/free lists, trimming and writeback policy.

### 6.2 Virtual memory

- [ ] Address spaces, VAD-equivalent structures, page tables, copy-on-write, guard pages, protections, execute prevention.
- [ ] User/kernel address split and target-compatible address generation constraints.
- [ ] Commit charge, quotas, working sets, aging/trimming, pagefile integration.
- [ ] Section objects, file-backed mappings, image mappings, shared memory, cache-coherent views.
- [ ] ASLR/CFG/HVCI-facing constraints where applicable.

### 6.3 Cache manager (`Cc`)

- [ ] File cache maps, lazy writer, read-ahead/write-behind, dirty page tracking.
- [ ] Interaction with memory manager, file systems, IO completion, and power transitions.

**Compatibility gate:** allocation/mapping/protection/fault tests match target; memory-pressure invariants hold; driver mapping APIs pass black-box tests.

## Phase 7 — object manager (`Ob`) and security reference monitor (`Se`)

### 7.1 Object manager

- [ ] Object headers, type objects, namespace directories, symbolic links, object attributes, parse/open/create procedures.
- [ ] Handle tables, access masks, inheritance, duplication, auditing hooks, object callbacks.
- [ ] Reference/dereference lifetime exactly, including races, temporary references, close-on-last-reference behavior.
- [ ] Quotas and object charging.

### 7.2 Security reference monitor

- [ ] Access tokens, users/groups/privileges, integrity levels, capabilities, claims, impersonation.
- [ ] ACL/DACL/SACL evaluation, owner/group handling, mandatory policy, access check ordering.
- [ ] Auditing and privilege checks.
- [ ] AppContainer/silo-facing behavior where in target scope.

**Compatibility gate:** handle/object/access matrices pass differential success and failure tests under concurrent close/open/reuse stress.

## Phase 8 — process and thread manager (`Ps`)

- [ ] Process/thread object creation and teardown.
- [ ] Process IDs/thread IDs, handle reuse behavior, process trees, initial user-mode image setup.
- [ ] Jobs, nested jobs, silos if selected, quotas, process mitigation policy.
- [ ] Notify routines for process/thread/image load in correct order.
- [ ] Thread termination, APC interaction, impersonation hooks, TLS-facing kernel semantics.
- [ ] Minimal/pico process interfaces only if required by target or explicitly scoped.

**Compatibility gate:** creation/deletion/notification ordering and object lifetimes match target traces; real `ntdll`-level process bootstrap progresses.

## Phase 9 — registry/configuration manager (`Cm`)

- [ ] Hive parsing/writing compatible with target registry format.
- [ ] Key objects, symbolic links, volatile keys, security, transactions where applicable.
- [ ] Notifications, registry callbacks, virtualization layering requirements.
- [ ] SYSTEM/SOFTWARE/SAM/SECURITY hive loading semantics and boot-critical access ordering.

Reuse chily's read-only `regf` work as a starting point, but write support and concurrency are substantially larger.

## Phase 10 — I/O manager (`Io`), PnP, power, and driver model

### 10.1 I/O core

- [ ] Driver objects, device objects, device extensions, file objects, device stacks.
- [ ] IRP creation/queuing/cancellation/completion, priority/boost semantics.
- [ ] MDLs, user buffer probing/locking, direct/buffered/neither IO.
- [ ] Completion ports, APC completion delivery, IO priority, bandwidth reservation behavior if in scope.
- [ ] Driver loading/unloading, image verification hooks, driver object lifecycle.

### 10.2 Plug and Play

- [ ] Device tree, enumeration interfaces, resource arbitration, device relations, interfaces, device instance IDs.
- [ ] PnP IRPs and state machine, query/remove/start/stop/surprise removal ordering.
- [ ] ACPI integration and driver stack construction.

### 10.3 Power manager

- [ ] System/device power states, power IRP ordering, idle detection, wake sources.
- [ ] Thermal/power constraints in VM and hardware profiles.

### 10.4 Driver compatibility surfaces

- [ ] WDM support routines and exact IRQL/ownership contracts.
- [ ] WDF interaction surfaces where KMDF/UMDF rely on kernel behavior.
- [ ] Storport/NDIS/ACPI/PCI/class driver-facing contracts as needed by selected driver matrix.
- [ ] Driver Verifier-equivalent validation modes to expose North and driver violations.

**Compatibility gate:** selected Microsoft and third-party boot/storage/input drivers load and operate in QEMU without binary patching; traces match event ordering where observable.

## Phase 11 — ALPC, system events, ETW/WMI, transactions, diagnostics

- [ ] ALPC ports, sections, message queues, completion lists, impersonation, cancellation, kernel/user transports.
- [ ] ETW/WMI provider registration, sessions, buffers, security, kernel logger channels.
- [ ] KTM transactions and CLFS dependencies.
- [ ] WHEA error handling paths.
- [ ] Energy/power diagnostics, system time-of-day/update semantics.
- [ ] Global flags, object auditing, kernel profiling.

These systems are easy to defer and fatal to omit from any parity claim.

## Phase 12 — boot a real Windows user-mode environment

This is the first meaningful end-to-end compatibility milestone.

- [ ] Map and start `smss.exe` or a controlled equivalent.
- [ ] Implement enough `ntdll` syscall surface for process initialization.
- [ ] Support required sections, ALPC, registry, objects, memory operations, files/devices, and completion behavior.
- [ ] Boot through `smss.exe` initialization milestones.
- [ ] Progress to `csrss.exe`, `wininit.exe`, `services.exe`, and `lsass.exe` only after their respective dependency matrices exist.
- [ ] Define exact expectations when running Microsoft user-mode binaries locally for testing; do not redistribute them.

**Compatibility gate:** a scripted boot reaches a documented milestone with unmodified target user-mode binaries in a local test VM, and every required syscall has a corresponding passing differential test.

## Phase 13 — compatibility hardening and bug compatibility

- [ ] Expand negative tests: malformed pointers, overlapping buffers, invalid handles, closed handles, reused handles, race windows, access-mask combinations, object namespaces, unicode normalization, path parsing, alignment, and integer overflows.
- [ ] Compare validation order, not only final status.
- [ ] Create quirk registry with version-scoped behavior.
- [ ] Stress multiprocessor interleavings and handle/table/object reuse.
- [ ] Fuzz syscall parameter marshalling and driver-controlled inputs.
- [ ] Run long-duration stability tests under memory pressure, IO pressure, CPU saturation, and device removal.

**Parity gate:** each component individually satisfies `AGENTS.md` section 10.

## Phase 14 — security feature parity

- [ ] SMEP/SMAP/NX/kernel page protection policy.
- [ ] Kernel ASLR-compatible layout constraints.
- [ ] CFG/kernel control-flow behavior where applicable.
- [ ] Speculative execution mitigations and their performance-visible controls.
- [ ] Hypervisor/VBS interaction interfaces; secure kernel is separate and must not be falsely represented as implemented.
- [ ] HVCI compatibility mode or explicit unsupported-state behavior.
- [ ] Driver signature/policy enforcement behavior as a compatibility surface, not as a circumvention target.
- [ ] Patch/tamper-resistance design consistent with Rust memory safety and threat model.

**Gate:** threat-model review and exploit-mitigation tests pass; security posture is at least equivalent on implemented surfaces.

## Phase 15 — performance program

Performance work starts early, but the claim gates are late because correctness must be stable first.

### 15.1 Measurement infrastructure

- [ ] Same-machine/same-VM Windows baseline.
- [ ] Deterministic host timing with serial or hypervisor-independent instrumentation.
- [ ] CPU performance counters, scheduler tracing, IO latency distribution, memory allocator metrics.
- [ ] Raw artifact retention and automated regression detection.

### 15.2 Candidate 100x domains

Potential domains where large constant-factor or asymptotic wins may be possible:

- object lookup/open/close in hot namespaces;
- handle table operations under high concurrency;
- pool allocation/free microtransactions;
- syscall dispatch for fixed inexpensive operations;
- section mapping/unmapping and VAD operations in allocation-heavy workloads;
- scheduler wake/context-switch pipelines in contrived high-frequency workloads;
- registry hive parse/query and cached key lookup;
- IRP allocation/completion in loopback or null-device workloads;
- boot-chain file resolution and driver dependency preparation (already demonstrated as a microdomain by chily).

### 15.3 Optimization levers

- cacheline-aware data layout and separation of hot/cold fields;
- per-CPU and NUMA-local allocation;
- read-copy-update or epoch-based reads where semantics permit;
- batching without changing completion ordering;
- lock elision only when single-owner invariants are proven;
- SIMD/zero-copy parsing;
- prefetching and branch-layout optimization;
- compile-time specialization where ABI-visible behavior is unchanged;
- removing synchronization only after proving it unnecessary under all supported concurrency.

### 15.4 Required honesty controls

- [ ] No blanket "100x faster kernel" claim.
- [ ] Every 100x statement names metric, hardware, build, workload, percentile/confidence interval, and commit.
- [ ] Any regression in correctness invalidates the performance claim until fixed.
- [ ] Benchmarks must remain representative enough to expose real semantic work.

## Phase 16 — architecture expansion and adjacent subsystems

Only after x64 foundation stability:

- [ ] ARM64 architecture layer and syscall ABI.
- [ ] win32k compatibility assessment as a separate major project boundary.
- [ ] Secure kernel/VBS companion architecture.
- [ ] Hypervisor integration interfaces.
- [ ] Full storage/network/input/display boot-critical driver ecosystem validation.
- [ ] installer/recovery/hibernation/resume paths.
- [ ] kdump/live dump, hotpatching, and servicing-facing behavior.

## Immediate first ten engineering tasks

1. Implement inventory downloader/validator for j00ru syscall data.
2. Implement PE export scanner that reads local corpus files and emits JSON/TOML inventories.
3. Create target configuration schema.
4. Implement NT scalar/status/object-attribute core types with unit tests.
5. Create spec schema and coverage validator.
6. Select exact Windows reference build and record corpus hashes.
7. Write first behavioral specs for syscall dispatch, object handles, and pool allocation.
8. Boot a minimal x64 Rust kernel in QEMU with serial output, exceptions, and one timer interrupt.
9. Add Windows baseline harness design for syscall black-box probes.
10. Implement first performance harness for a target-independent microbenchmark with explicit no-claim labeling.

## Success criteria summary

PROJECTNORTH may eventually claim full functional parity only when every component in the target matrix passes the definition in `AGENTS.md`. It may claim 100x only for benchmarks satisfying `docs/performance.md`. Anything less is progress, not parity.
