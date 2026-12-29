# PROJECTNORTH

PROJECTNORTH is a compatibility-first, clean-room reimplementation of the Windows NT kernel in Rust. The initial target is the x86-64 kernel ABI and externally visible behavior of Windows 11 24H2 / Windows Server 2025, with Windows 11 25H2 tracked as a rolling compatibility target.

The project follows the measurement discipline started by [Project Chily](https://github.com/AZGDO/chily): implement data-driven NT semantics in reusable `no_std` Rust, prove behavior against real Windows artifacts, and publish only measurements that can be reproduced.

> **Status:** Blood-first UEFI/KVM NT kernel **plus** a verified drop-in `flex --native-x64` Blood-recompiled `ntoskrnl.exe` pipeline. **Live milestone:** **1,259 Blood-recompiled `ntoskrnl.exe` functions** (including `RtlCopyMemory` and `KeZeroPages` with native `.bpdata`/`.bthnk` SEH unwinding) boot unmodified **Windows 11 26H2 (`10.0.26100.9457`) straight to Desktop** (`winver.exe` + `explorer.exe`) on AMD Ryzen 7 KVM (`WIN11_DESKTOP_READY`), while `PROJECTNORTH`'s standalone Blood UEFI kernel passes `66/66` hardware/executive markers, `217/217` unit tests, `4`-core SMP `flex_nt_*` stress (`1,024` `lock cmpxchg16b` SList ops, `0` traps), and live Ring-0 `KiInitializeBootStructures(0)` at randomized KASLR base `0xFFFFF80412340000`. See [docs/win11-blood-evidence.md](docs/win11-blood-evidence.md) for full verified logs, SHA-256s, and honest boundaries.

![Windows 11 26H2 Desktop booted on 1,259 live Blood-recompiled ntoskrnl.exe functions](docs/win11_blood_1259_winver.png)

## North vs NTOS Benchmark Summary (Measured)

All numbers below are directly measured on **AMD Ryzen 7 5700X3D KVM** (`vellum-ubuntu`) and **Apple M1 Max** (QEMU TCG). `PROJECTNORTH` boots its own UEFI kernel to its 66-marker proof sentinel; only `NTOS` and `NTOSBLD` boot full Windows 11 Desktop.

| Metric | Stock `NTOS` (`ntoskrnl.exe`) | Blood `NTOSBLD` v8 (`1,259` live fn) | `PROJECTNORTH` Default (no `flex`) | `PROJECTNORTH` W2 Master (`--kernel`) | `PROJECTNORTH` W3 Drop-In (KASLR) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Boot Target** | Win11 26H2 Desktop | Win11 26H2 Desktop (`explorer.exe`) | UEFI proof (`66/66`) | UEFI + `18,696` `flex` fn (`66/66`) | UEFI + KASLR `NTOSBLD` (`66/66`) |
| **On-Disk Size** | `13.10 MB` (`13,104,632 B`) | `57.34 MB` (`57,344,000 B`) | `1.25 MB` | `73.19 MB` | `1.28 MB` EFI + `92.23 MB` PE |
| **Virtual `SizeOfImage`** | `0x1450000` (`21.30 MB`) | `0x4607000` (`73.43 MB`) | — | — | `0x5fc9000` PE |
| **`.pdata` Unwind Entries** | `37,910` | `79,832` (sorted, `0` overlaps) | — | `37,910` (NRDT) | `89,314` (sorted) |
| **Exports** | `3,390` PE (`3,276` named) | `3,390` PE (lossless) | `1,629` WDM C + `3,361` internal | `3,282` named + `3,312` ordinals | `3,390` PE |
| **Live Blood Funcs** | `0` | `1,259` (`13,297` in `payload.dll`) | `0` | `18,696` emitted | `16,685` (`10/10` checks) |
| **Warm Build Time** | N/A | `64.8 s` payload + `~0.4–0.7 s` merge | `4.1 s` (Mac) | `4.14 s` (Ryzen) | `3.67 s` warm PE |
| **KVM Boot Time** | `46.0 s` (`4` vCPU) / `43.1 s` (`0 fn`) | `50.5 s` (`1`), `58.3 s` (`1,049`), `75.7 s` (`1,259`, `2` vCPU) | `0.83 s` (`4` vCPU) | `1.73 s` (`4` vCPU, `40/40`) | `1.53–2.63 s` (`4` vCPU, `10/10`) |
| **Status** | `WIN11_DESKTOP_READY` | `WIN11_DESKTOP_READY` + `WIN11_PROOF_RENDERED` | `PASS 66/66`, `0` traps | `PASS 66/66`, `0` traps | `PASS 66/66`, `0` traps |

## Quick Verification & Drop-In PE Pipeline

```sh
# Tier 1: Blood unit tests (217/217) + --profile core QEMU TCG boot (66/66, 32/32 live calls)
python3 scripts/verify_tiers.py --tier fast

# Tier 2: Full Wave 2 Master + native 16-core Ryzen 7 KVM Phase-0 gate (40/40, 0 traps, ~9s warm)
python3 scripts/verify_tiers.py --tier full-kvm --native-remote --flex-kernel-dir /tmp/flex_wave2_master

# Drop-in winload.efi-bootable PE32+ ntoskrnl_blood.exe linker (sorted .bpdata, DVRT preserved, exact CheckSum)
python3 scripts/flex_pe_link.py --base-ntoskrnl <stock_ntoskrnl.exe> --flex-native-dir /tmp/flex_native_ntoskrnl --bpdata-option2 --ltcg-preserve-regs --out <ntoskrnl_blood.exe>

# Automated ephemeral CoW qcow2 Win11 KVM runner & O(log N) BugCheck bisector
python3 scripts/kvm_win11_bisect.py --help
```

Key Blood runtime & tooling files added for this pipeline:
- `blood/rt/flex_native_rt.{h,c,S}` — freestanding MS-x64 native runtime (`g_flex_image_base`, 1-insn direct `CR3` loads/stores, stack-local `flex_native_frame_top`, bidirectional `flex_native_call_x64`, `hal_read_rflags`, `__chkstk`, `0` `gs:0x58` TLS)
- `blood/rt/hal_x64.c`, `blood/rt/wdm_thunks.c`, `blood/north_boot/boot.blood` — Ring-0 `KUSER_SHARED_DATA` (`0xfffff78000000000`), per-CPU `KPCR`/`KPRCB`, PE32+ `DIR64` kernel relocator, ordinal + name `flex_nt_*` driver takeover, 4-core SMP `SList` stress, and KASLR `CR3` `/NORTH/NTOSBLD.EXE` loader
- `scripts/{build_flex_kernel,flex_pe_link,kvm_native_build,kvm_remote,kvm_win11_bisect,win11_parallel_probe,north_toolchain,verify_tiers}.py` — fast cached builds, native remote `lld-link`, zero-sudo `qsd-ntfscp` CoW injection, and 4-way parallel QMP-symbolized KVM probing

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

- [docs/win11-blood-evidence.md](docs/win11-blood-evidence.md) — verified Win11 26H2 Blood `ntoskrnl.exe` Desktop boot, KVM matrix, SHA-256s, and open frontier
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
