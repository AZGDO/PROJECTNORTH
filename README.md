# PROJECTNORTH

PROJECTNORTH is a compatibility-first, clean-room reimplementation of the Windows NT kernel in Rust. The initial target is the x86-64 kernel ABI and externally visible behavior of Windows 11 24H2 / Windows Server 2025, with Windows 11 25H2 tracked as a rolling compatibility target.

The project follows the measurement discipline started by [Project Chily](https://github.com/AZGDO/chily): implement data-driven NT semantics in reusable `no_std` Rust, prove behavior against real Windows artifacts, and publish only measurements that can be reproduced.

> **Status:** early kernel foundations with a QEMU/OVMF bare-metal proof. NT ABI primitives, x64 CPU feature inventory, exact ring-zero GDT/TSS/IDT construction, controlled identity paging, dynamic four-level small-page mapping, boot-handoff validation, deterministic fixed-capacity priority scheduling and dispatcher-event wait infrastructure, object lifetime/handle-table and namespace-directory infrastructure, SID/ACL security parsing, and a fixed-capacity process/thread and IRP/device-stack and registry key/value foundations, and a pre-heap physical frame allocator and fixed-capacity kernel-pool allocation are implemented with unit coverage; the UEFI proof exits boot services, activates CPU tables and a controlled CR3 identity map, completes an INT3 return, validates memory-map/ACPI-MADT/APIC-HPET-clock/kernel-context-switch/register-preserving syscall-ring3-GS/user-memory-copy/CPU/frame lifecycle, and captures a deliberate divide exception as controlled serial bugcheck evidence. No Windows-compatible kernel services, driver compatibility, syscall parity, or performance claim has been demonstrated.

## Mission

Build a Rust NT kernel that:

1. boots on UEFI x86-64 hardware and QEMU;
2. implements the NT kernel, executive, and HAL interfaces needed by real Windows drivers and user-mode system processes;
3. matches documented and observed Windows behavior bit-for-bit where that behavior is contractual, including edge cases and non-bug-compatible error paths;
4. measures every optimization against a same-machine Microsoft Windows baseline;
5. pursues a 100x+ speedup only on explicitly defined kernel hot-path benchmarks, without weakening compatibility or security.

## What is explicitly not claimed

- **No blanket 100x claim.** A whole operating system cannot honestly be declared "100x faster": firmware, devices, applications, drivers, and syscall ABI semantics impose floor costs. The roadmap defines isolated metrics where a 100x target is testable and requires the project to retract or narrow the claim if measurements do not support it.
- **No immediate 1:1 parity claim.** NT compatibility includes thousands of exports, hundreds of system calls, undocumented state machines, driver-visible structure layout, IRQL ordering, object lifetimes, security checks, and historically load-bearing bugs. Parity is treated as a verification problem with machine-readable evidence, not as a marketing statement.
- **No use of leaked Microsoft source code.** Contributions derived from leaked or otherwise restricted Microsoft source are prohibited.
- **No copying decompiler output.** [fast-decomp](https://github.com/DimitriFourny/fast-decomp) is an evidence-generation tool, not a source generator. Implementation must be written from independently reviewed behavioral specifications.

## Why fast-decomp matters

`fast-decomp` is a Rust x86-64 static decompiler. Its public benchmark reports whole-program decompilation 201-543x faster than Ghidra 12.2 on the measured corpus, with deterministic output and explicit unknowns. PROJECTNORTH uses it to accelerate *analysis inventory and evidence extraction* for Microsoft PE binaries such as `ntoskrnl.exe`, `hal.dll`, `kdcom.dll`, boot applications, and drivers.

It does **not** make a Windows rewrite automatic. Its output is experimental, may contain heuristic names/types, and is pseudocode derived from copyrighted binaries. PROJECTNORTH therefore uses a strict separation:

1. analyst extracts facts and behavior;
2. analyst writes a behavioral specification with provenance;
3. implementer uses specifications, public documentation, and black-box observations;
4. verifier compares implementation behavior against Windows on the same inputs.

See [docs/reverse-engineering.md](docs/reverse-engineering.md).

## Compatibility target

| Item | Initial target |
|---|---|
| Architecture | x86-64 (AMD64), APIC/x2APIC, UEFI |
| Windows ABI target | Windows 11 24H2 / Server 2025 |
| Rolling target | Windows 11 25H2 |
| NT syscall inventory | 489 x64 NT syscalls in j00ru's current table for Server 2025 / Windows 11 25H2 |
| win32k syscall inventory | 1,480 for Server 2025, 1,485 for Windows 11 25H2; explicitly outside the initial ntoskrnl scope |
| Kernel export inventory | Geoff Chappell's catalog lists 3,354 current/discontinued x86/x64 kernel exports through Windows 10 2004; the exact target inventory must be generated from the chosen target build |
| Scope | `ntoskrnl.exe` executive/kernel semantics plus HAL ABI and boot-critical kernel driver contracts |
| Out of initial scope | win32k GUI, DirectX, user-mode Win32 DLLs, shell, applications |

## Repository layout

```text
crates/north-core      shared no_std NT types, status codes, synchronization-independent core
crates/north-abi       machine-generated/targeted ABI metadata and syscall-table schema
crates/north-hal-x64   x86-64 hardware abstraction nucleus
crates/north-mm        pre-heap physical-memory management primitives
crates/north-kernel    kernel composition root and boot validation
crates/north-boot      UEFI bare-metal boot proof using the kernel foundations
docs/                  research, architecture, compatibility, performance, reverse-engineering rules
scripts/               reproducible evidence and inventory tools
analysis/              local evidence/specification workspace; binaries are not committed
```

## Documentation

- [ROADMAP.md](ROADMAP.md) — full phased implementation and validation plan
- [docs/kernel-status.md](docs/kernel-status.md) — current kernel status snapshot and parallel subsystem ownership map
- [AGENTS.md](AGENTS.md) — mandatory working rules for humans and AI agents
- [docs/research.md](docs/research.md) — research base and source evaluation
- [docs/architecture.md](docs/architecture.md) — target decomposition and crate boundaries
- [docs/compatibility.md](docs/compatibility.md) — parity definition, evidence model, and matrices
- [docs/performance.md](docs/performance.md) — benchmark methodology and the exact meaning of the 100x goal
- [docs/reverse-engineering.md](docs/reverse-engineering.md) — clean-room/fast-decomp evidence pipeline
- [docs/testing.md](docs/testing.md) — unit, differential, fuzz, VM, and driver compatibility validation

## License

Unless otherwise noted, PROJECTNORTH code is dual-licensed under Apache-2.0 OR MIT. Documentation inherit the same licensing unless a file says otherwise.
