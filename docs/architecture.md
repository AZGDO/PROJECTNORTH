# Architecture

PROJECTNORTH is a Rust workspace organized around semantic boundaries, not around the layout of Microsoft's compiled binaries. The binary-compatible surface is explicit; internal implementation can use safer and faster structures as long as externally visible behavior is preserved.

## Design principles

1. **Compatibility before internal elegance.** Rust design must serve observable NT semantics.
2. **No accidental monolith.** Managers communicate through documented internal traits and narrow interfaces.
3. **Safety by construction.** Memory-safe Rust is default; `unsafe` is concentrated in hardware/ABI/interpreter boundaries.
4. **Concurrency correctness first.** Fast paths are valid only after synchronization semantics are proven.
5. **Evidence-linked implementation.** Every subsystem module references spec IDs.
6. **Testable on host and in VM.** Pure semantics should be unit-testable outside the booted kernel.

## Workspace crate map

The initial crates are intentionally small. They will split as implementation grows.

```text
north-core       NT scalar types, statuses, object attributes, shared ABI-independent primitives
north-abi        machine-readable syscall/export/layout metadata generated from validated inventories
north-hal-x64    x86-64 CPU/interrupt/timer/paging/SMP hardware abstraction
north-mm         pre-heap physical memory primitives
north-kernel     composition root; executive/kernel managers and boot initialization
north-boot       UEFI loader/boot handoff and bare-metal boot proofs, informed by chily
```

Expected future crates:

```text
north-ke         kernel nucleus: IRQL, traps, scheduler, dispatcher, DPC/APC
north-ex         executive/runtime: pool, work items, RTL support
north-ob         object manager
north-ps         process/thread manager
north-se         security reference monitor
north-io         I/O manager and driver model
north-cm         configuration manager/registry
north-cc         cache manager
north-alpc       ALPC
north-etw        ETW/WMI tracing infrastructure
north-verifier   strict driver/kernel validation modes
north-testkit    host-side differential test infrastructure
```

Crates may be merged or split when dependency reality is known; the matrix is the stable contract, not crate names.

## Target runtime layering

```text
user mode
  ntdll/system processes/drivers under test
    syscall boundary, exception/debug/ALPC/object interfaces
kernel mode
  executive managers: Ob Mm Ps Io Cm Se Cc Ex Ktm Etw Dbgk Whea
  kernel nucleus: Ke/Ki scheduler, dispatcher, traps, IRQL, synchronization
  driver runtime surface: WDM/WDF-facing exports and callbacks
  HAL abstraction: timers, interrupt controllers, DMA, ACPI/platform, SMP
hardware/virtualization
  x86-64 CPU, APIC/x2APIC, ACPI/UEFI platform, memory, devices
```

`ntoskrnl.exe` in Windows contains both executive managers and the kernel nucleus. PROJECTNORTH does not need to reproduce Microsoft's file composition, only externally visible behavior.

## Boot architecture

Initial boot sequence:

1. UEFI firmware loads North boot application.
2. Boot application obtains memory map, ACPI/UEFI data, boot device access, kernel image, boot configuration, registry/hive data, and initial driver list.
3. Boot application constructs a versioned handoff structure.
4. Kernel entry validates handoff version and feature bits.
5. Serial/debug output and panic/bugcheck reporting initialize first.
6. x64 CPU nucleus initializes GDT/IDT/TSS, control registers, syscall entry, exception paths.
7. Physical memory frame database and kernel virtual layout initialize.
8. BSP scheduler/idle context initializes; AP startup follows.
9. Executive phases initialize in dependency order.
10. Boot drivers load according to registry ordering and device dependencies.
11. Initial process/user-mode handoff begins only when required syscall/object/storage/registry surfaces are ready.

The exact structure of the handoff is internal. It does not need to match Microsoft's private winload/ntoskrnl ABI unless a compatibility goal explicitly requires loading Microsoft kernel components, which is not the current plan.

## Memory layout strategy

A stable kernel layout must be defined before large subsystems land. Requirements:

- user/kernel virtual split compatible with target expectations;
- direct physical map or equivalent high-performance frame access;
- kernel image, PFN database, pool regions, system PTEs, hyperspace/debug regions as design-specific internal regions;
- no ABI-exposed layout assumption unless black-box evidence shows one;
- support for KASLR-like relocation insofar as debugger/driver-visible behavior requires;
- strict NX/write XOR execute policy for kernel memory where practical.

## Concurrency architecture

NT semantics expose a specific hierarchy of IRQL, dispatcher state, APC/DPC behavior, and object waits. Internal implementation choices must preserve these.

Core rules:

- no blocking wait at inappropriate IRQL;
- spinlock acquisition/release ordering explicit;
- memory ordering uses atomics, never data races;
- object lifetime uses reference counting plus explicit teardown states;
- concurrent close/use/reuse behavior must be testable;
- scheduler state transitions centralized enough to validate;
- every lock has a documented ordering rank or proof no ordering is needed.

Rust's type system should encode as many constraints as practical, but ABI-facing callbacks can violate assumptions; boundaries must validate dynamically.

## Compatibility shims versus core design

Avoid scattering compatibility hacks through managers. Use three layers:

1. **Core semantic state machine** — implements correct behavior.
2. **ABI adapter** — marshals exact target structures, validation order, status returns.
3. **Quirk layer** — version-scoped behavior deviations, each linked to evidence.

This prevents target quirks from corrupting internal invariants.

## Driver model architecture

The driver-facing surface is one of the highest-risk areas.

Required properties:

- binary-compatible exported routines and calling conventions;
- exact IRP/device object/driver object semantics;
- callbacks invoked in correct order and context;
- user buffer probing/copying exactly compatible;
- driver unload and object lifetime safe under asynchronous IO;
- strict verifier mode catches violations without compromising non-verifier semantics;
- no trust in driver correctness: all cross-boundary pointers and lengths validated.

## Security architecture

Rust removes many memory-safety bug classes internally, but compatibility requires implementing Windows security policy, not bypassing it.

Mandatory controls:

- object access checks before privileged operations;
- correct impersonation and subject-context capture;
- user pointer probing at syscall/driver boundaries;
- separation of kernel/user executable memory;
- mitigation state reporting truthful rather than cosmetic;
- strict audit of `unsafe` blocks;
- no implementation of vulnerable legacy behavior unless required, isolated, and documented.

## Performance architecture

Performance is designed in, but measured after correctness:

- data-oriented hot structures;
- per-CPU state for scheduler/allocator/interrupt paths;
- cacheline separation for contended fields;
- immutable or epoch-protected lookup tables where lifetime permits;
- allocation-free or low-allocation hot paths;
- batching only where completion ordering permits;
- tracing hooks with near-zero disabled cost.

Optimization hypotheses must reference benchmark IDs in `docs/performance.md`.

## Reliability architecture

- Kernel invariant checker in debug builds.
- Fault-injection hooks for allocation failure, IO failure, driver misbehavior, corruption of input data, and races.
- Structured bugcheck equivalents with machine-readable serial output before graphical/bootvid concerns.
- Panic paths that never recurse indefinitely and preserve evidence.
- QEMU gdbstub workflow inherited from chily for execution breakpoints and memory inspection.

## Build and target strategy

- Host tools: stable Rust, normal `std` test harnesses.
- Kernel: `no_std`, x86_64 custom target or carefully controlled bare-metal target.
- UEFI boot component: `x86_64-unknown-uefi` where suitable.
- No C runtime requirement.
- Reproducible pinned toolchain in `rust-toolchain.toml`.
- CI eventually validates host tests, formatting, lint, documentation schema, and QEMU boot smoke tests.
