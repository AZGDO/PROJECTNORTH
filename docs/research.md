# Research base

This document records the research foundation for PROJECTNORTH. It separates verified public facts, independent reverse-engineering references, open questions, and project decisions. It is not legal advice.

Last updated: 2026-12-04.

## Executive summary

A Windows NT kernel reimplementation is a multi-decade-scale compatibility problem if pursued casually. PROJECTNORTH can still make disciplined progress by narrowing the target, making compatibility machine-readable, using fast static analysis to inventory binaries quickly, and treating performance as a measured outcome rather than a premise.

The most important findings are:

1. Microsoft publicly documents the major kernel-mode managers and libraries, but not enough behavior for 1:1 compatibility by itself.
2. Modern x64 Windows exposes roughly 489 NT system calls in the current j00ru table for Server 2025 / Windows 11 25H2; win32k adds about 1,480-1,485 more and is outside the initial ntoskrnl scope.
3. The kernel export surface is thousands of routines/variables. Geoff Chappell catalogued 3,354 current and discontinued x86/x64 exports through Windows 10 2004; current Windows 11/Server 2025 exports must be inventoried directly.
4. ReactOS proves that an independent NT-like kernel is possible, but its target is NT 5.2-era compatibility and it is GPL-licensed. It is a reference for architecture and behavior, not a code source for this permissively licensed Rust project.
5. fast-decomp is unusually well matched to the inventory problem: it decompiles x86-64 PE files quickly, uses explicit unknowns, is deterministic, and has measured 201-543x whole-program speed advantages over Ghidra 12.2 on its public corpus. It is experimental and must remain an evidence tool.
6. The Microsoft public symbol server license restricts use of symbols/binaries to purposes stated in its terms, including performance/security/functional debugging and testing of software as used with Microsoft software. PROJECTNORTH must review and record exact permitted use before relying on symbols.
7. A blanket "100x faster Windows kernel" claim is not technically meaningful. Specific hot paths may be 100x faster if semantics are preserved and measurements prove it, but syscall entry, hardware, driver behavior, devices, and application workloads impose lower bounds.

## Primary public Microsoft sources

### Kernel component architecture

Microsoft's [Kernel-Mode Driver Architecture Design Guide](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/) is the top-level authoritative map. It names these kernel-mode managers/libraries:

- Object Manager — object creation/destruction, namespace, resource accounting, access rights, lifetime: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-object-manager)
- Memory Manager — physical/virtual allocation, memory-mapped files, shared memory, copy-on-write: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager)
- Process and Thread Manager — execution of threads in processes: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-process-and-thread-manager)
- I/O Manager — application/driver communication and device IO: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-i-o-manager)
- Plug and Play Manager — device addition recognition and device stack coordination: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-plug-and-play-manager)
- Power Manager — orderly power-state transitions: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-power-manager)
- Configuration Manager — registry management, notifications, callbacks: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-configuration-manager)
- Kernel Transaction Manager — kernel-mode transaction processing: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-kernel-transaction-manager)
- Security Reference Monitor — access-control support routines: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor)
- Kernel Library — scheduling, hardware interrupt routing, low-level operations: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-kernel-library)
- Executive Support Library — object, memory, process/thread, IO, and configuration services: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-executive-support-library)
- Run-Time Library — shared utility routines: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-run-time-library)
- Safe String Library — safer kernel string operations: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-safe-string-library)
- DMA Library — direct memory access support: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-dma-library)
- HAL Library — hardware abstraction routines: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-hal-library)
- CLFS Library — transactional logging: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-clfs-library)
- WMI Library — management instrumentation: [docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-wmi-library)

These pages are necessary but not sufficient: they focus on what driver writers are supported to use, not every externally visible behavior of `ntoskrnl.exe`.

### Boot process

Microsoft's [Windows startup troubleshooting documentation](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/windows-boot-issues-troubleshooting) divides startup into:

1. PreBoot / UEFI firmware;
2. Windows Boot Manager (`bootmgfw.efi` on UEFI);
3. Windows OS Loader (`winload.efi`);
4. Windows NT OS Kernel (`ntoskrnl.exe`).

The kernel loads the SYSTEM hive and BOOT_START drivers, then passes control to the session manager (`smss.exe`). PROJECTNORTH can reuse chily's boot-chain measurements and parsers, but full kernel boot requires much more than chainloading winload.

### Driver behavior and validation

Important documented kernel constraints include:

- Driver Verifier automatic checks for IRQL misuse, invalid pool/free operations, synchronization misuse, unloading cleanup, and related violations: [Automatic Checks](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/automatic-checks)
- Forced IRQL checking pressure-tests pageable-memory access at elevated IRQL and spinlock/synchronization object placement: [Force IRQL Checking](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/force-irql-checking)
- WDM versioning rules and IRP differences: [Differences in WDM Versions](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/differences-in-wdm-versions)

PROJECTNORTH should implement a verifier-like strict mode early because it turns hidden invariant violations into deterministic bugchecks.

### Security mitigations

Public references to track include:

- [Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)
- [Virtualization-based security](https://learn.microsoft.com/en-us/windows/security/hardware-security/virtualization-based-security)
- [HVCI / memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)

HVCI moves kernel-mode code-integrity enforcement into hypervisor-protected infrastructure; normal-kernel code continues executing in the normal kernel. Therefore implementing `ntoskrnl` alone does not implement VBS or the secure kernel, and PROJECTNORTH must not imply otherwise.

### Microsoft public symbols

Microsoft documents the [public symbol server](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols), commonly:

```text
srv*<cache>*https://msdl.microsoft.com/download/symbols
```

The [symbol-server license terms](https://learn.microsoft.com/en-us/legal/windows-sdk/microsoft-symbol-server-license-terms) say symbol items may be used solely for purposes including performance, security, or functional debugging and testing of the licensee's software as used with Microsoft software, or as otherwise authorized. Whether and how that covers each PROJECTNORTH workflow must be decided explicitly and documented before use. Do not treat public availability as unrestricted redistribution or implementation-copy permission.

## Independent public references

### j00ru/windows-syscalls

[j00ru/windows-syscalls](https://github.com/j00ru/windows-syscalls/) contains machine-readable syscall tables for Windows NT through current Windows 11/Server releases. Relevant current x64 counts measured from the repository at commit `8a6806ac9148633e8afbbdb42e6002930b002741` are:

| Table/version | Entries |
|---|---:|
| `nt`, Windows Server 2025 x64 | 489 |
| `nt`, Windows 11 25H2 x64 | 489 |
| `win32k`, Windows Server 2025 x64 | 1,480 |
| `win32k`, Windows 11 25H2 x64 | 1,485 |

Pinned file hashes used for validation:

```text
x64/json/nt-per-system.json     SHA-256 a1998f5973cdff5fd2a28474e413a5074d66f65ab4555efc4b1911bf9f00e6ff
x64/json/win32k-per-system.json SHA-256 be333b3fc581f95463750f5a2b354c99ad4165198bcf7f0811e08cca33959043
```

These are interface facts and should be downloaded/validated locally rather than vendored wholesale until licensing is clarified.

### Geoff Chappell kernel export catalog

[Functions and Variables Exported from the Windows Kernel](https://www.geoffchappell.com/studies/windows/km/ntoskrnl/api/index.htm) catalogs more than 3,000 kernel exports. It states a count of 3,354 current/discontinued x86/x64 exports in builds through Windows 10 2004. This is a useful checklist but not current enough for Windows 11/Server 2025; PROJECTNORTH must derive the authoritative export list from target binaries.

### ReactOS

[ReactOS architecture](https://reactos.org/architecture/) describes an independently implemented NT kernel with Object Manager, IO Manager, Executive, scheduler, HAL variants, and bootloader. It targets NT 5.2-era behavior and supports x86/x64. ReactOS is evidence that an independent implementation is feasible, but not evidence that modern Windows parity is easy or near-complete.

ReactOS's [Intellectual Property Guideline](https://reactos.org/intellectual-property-guideline/) and its [2006 reset discussion](https://reactos.org/project-news/reset-reboot-restart-legal-issues-and-long-road-03/) are directly relevant. ReactOS adopted a strict US-style clean-room interpretation: one person analyzes and writes documentation, another implements. It also bars contributors who used leaked/restricted Windows source for the affected areas. PROJECTNORTH adopts the same conservative separation because the cost of contamination is existential.

ReactOS is primarily GPL. PROJECTNORTH is Apache-2.0 OR MIT. Do not copy ReactOS implementation code into PROJECTNORTH.

### ALPC and undocumented surfaces

Large portions of NT semantics are undocumented or only partially documented. Examples include ALPC port behavior, object type internals, system service validation order, and many information classes. ReactOS specs such as [`dll/ntdll/def/ntdll.spec`](https://github.com/reactos/reactos/blob/master/dll/ntdll/def/ntdll.spec) and source documentation can guide what exists, but black-box confirmation is required for exact behavior.

## fast-decomp assessment

Repository: [DimitriFourny/fast-decomp](https://github.com/DimitriFourny/fast-decomp), MIT license. Reviewed at commit `b64727aded1f6bcd60d866de425a349978522f7b` (2026-11-29).

### Relevant verified claims from its documentation

- static x86-64 decompiler for PE and ELF programs;
- input support includes MSVC, gcc, clang, mingw x86-64 code;
- experimental status;
- output separates proven facts, marked heuristics (`likely`), and user assertions;
- explicit unknowns are emitted rather than silently dropping unsupported semantics;
- deterministic byte-identical output independent of thread count;
- whole-program, parallel pipeline with per-function summaries;
- public benchmark reports 201-543x faster whole-program import+analysis+decompile than Ghidra 12.2 on measured inputs;
- measured throughput examples include OpenTTD 112,898 functions in 3.9-6.4 seconds and Godot 137,813 functions in about 22.6-28.4 seconds depending on the reported measurement context;
- its full selfcheck covered 862,105 functions / 83.4 million instructions across 29 corpus binaries without verification failure in the cited run.

### Fit for PROJECTNORTH

Strong fit:

- inventory exports/functions/call graphs of large PE binaries;
- quickly find implementation areas for documented exports;
- produce searchable evidence for control-flow and validation behavior;
- annotate structures/interfaces in a local evidence project;
- support fast comparison across Windows builds.

Weaknesses/limits:

- experimental;
- x86-64 only for full decompilation, so future ARM64 analysis needs another pipeline;
- x87/MMX/AVX-512 and some indirect-control-flow cases may remain unknown;
- heuristic types/names can be wrong;
- machine-code equivalence checks are not specifications of externally visible behavior;
- output is derived from copyrighted Microsoft binaries and cannot be copied into the implementation.

### Required use pattern

fast-decomp should be treated like a microscope, not a photocopier. It accelerates questions such as "which validations occur?", "what objects are referenced?", "what bit fields matter?", and "what changed between builds?". Black-box tests must still decide which behavior is contractual.

## Performance research

OS performance literature emphasizes measuring latency and bandwidth primitives that predict application behavior. lmbench's classic motivation is to isolate system bottlenecks rather than quote non-reproducible marketing numbers. Relevant background:

- [lmbench paper](https://www.usenix.org/legacy/publications/library/proceedings/sd96/full_papers/mcvoy.pdf)
- [lmbench benchmark documentation](https://github.com/intel/lmbench/blob/master/doc/benchmarks)
- UCLA summary of OS measurement discipline: [Measuring Operating Systems Performance](https://lasr.cs.ucla.edu/classes/111_fall16/readings/measuring.pdf)

PROJECTNORTH's benchmark plan is in [performance.md](performance.md). It uses same-machine baselines, explicit primitive definitions, repeated trials, variance reporting, and correctness gates.

## Architectural decomposition

The kernel is not one monolithic semantic unit. A workable decomposition is:

| Area | Primary responsibilities | Initial dependency |
|---|---|---|
| `Ke/Ki` | trap/interrupt/syscall entry, IRQL, scheduling, synchronization, DPC/APC, SMP | x64/HAL |
| `Ex` | executive init, pools, work items, runtime primitives | `Ke` basics |
| `Ob` | object types, namespace, handles, lifetime, callbacks | `Ex`, `Se` interfaces |
| `Mm` | physical/virtual memory, sections, faults, working sets | boot memory map, `Ke`, `Ex` |
| `Ps` | processes, threads, jobs, notifications | `Ke`, `Ob`, `Mm` |
| `Se` | tokens, ACLs, privileges, auditing, impersonation | `Ob` integration |
| `Io` | drivers, devices, IRPs, files, completion, buffers | `Ob`, `Mm`, `Ps`, `Ke` |
| `Pi/PnP` | device tree, enumeration, resource arbitration, PnP state machines | `Io`, ACPI/HAL |
| `Po` | system/device power states, power IRPs | `Io`, HAL |
| `Cm` | registry hives, keys, callbacks, transactions | `Ob`, `Mm`, file IO |
| `Cc` | cache maps, lazy writer, read-ahead/write-behind | `Mm`, `Io` |
| `ALPC` | ports, messages, sections, completion lists | `Ob`, `Mm`, `Ps` |
| `Ktm/Clfs` | transactions and logs | `Io`, `Ob`, `Mm` |
| `Etw/Wmi` | tracing/providers/sessions | `Ex`, `Ob`, `Ps` |
| `Dbgk/Kd` | debug objects, exception delivery, kernel debugging | trap/`Ps`/serial transport |
| `Whea` | hardware error reporting | HAL/platform |
| `Verifier` | strict validation and fault injection | all driver-facing surfaces |

See [architecture.md](architecture.md) for crate mapping.

## Major unknowns and risks

| Risk | Why it matters | Mitigation |
|---|---|---|
| Undocumented validation order | Error-path compatibility often depends on which check fires first | black-box negative tests with pairwise variation and trace comparison |
| Driver-visible ABI layout | Binary drivers compile against exact structures and callbacks | layout inventory, static assertions, test drivers, official headers first |
| Concurrency ordering | Object lifetime and scheduler behavior can be externally visible | SMP stress, deterministic interleaving harness, model testing |
| Bug compatibility | Applications/drivers may rely on quirks | version-scoped quirk registry with tests and security review |
| Modern mitigations/VBS | Some behavior depends on hypervisor/secure kernel outside ntoskrnl | define boundary; implement normal-kernel interfaces without claiming secure-kernel parity |
| Public symbol license | Symbols ease analysis but have restricted-use terms | legal/provenance review before use |
| GPL contamination | ReactOS is useful but license-incompatible with permissive copying | no copied implementation code; independent specs/tests |
| Scope explosion | Full Windows includes drivers, user mode, GUI, services | strict target boundary and compatibility matrices |
| 100x misuse | Big microbenchmark wins may not generalize | metric-specific claims only |

## Decisions recorded

1. Initial target is x86-64 Windows 11 24H2 / Server 2025 normal kernel, not win32k.
2. Windows 11 25H2 is tracked as a rolling delta target.
3. fast-decomp is pinned evidence tooling, not a code generator.
4. Microsoft binaries, hives, drivers, and symbols are never committed.
5. ReactOS may inform research but implementation code is not copied.
6. The project adopts the strict separation documented in `AGENTS.md`.
7. Performance claims must be metric-specific and reproducible.

## Open research questions

- Exact current export count and documentation status for the chosen Windows 11 24H2/Server 2025 binaries.
- Which undocumented kernel exports are actually required by representative boot-critical drivers.
- Which win32k dependencies, if any, are required before `smss`/`csrss` milestones.
- Precise behavior differences between 24H2, Server 2025, and 25H2 in syscall validation order.
- Whether public symbols can be used in the intended clean-room pipeline, and under exactly what internal process.
- How much of securekernel/VBS-facing behavior is required for a default modern Windows configuration versus a VM test configuration.
- Which third-party driver set should become the first compatibility certification corpus.
