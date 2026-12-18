# Porting Automation, Live Differential Oracle & Hydrogen Swarm Factory

PROJECTNORTH replaces manual single-file porting in 20k-line monoliths (`crates/north-core/src/system_calls.rs` and `crates/north-boot/src/lib.rs`) with an industrialized, strictly clean-room (`AGENTS.md` §3–4) pipeline designed for **15-way parallel Hydrogen agents**:

1. **Unified `#![no_std]` `NorthExecutive` + `O(1)` 489-Slot SSDT** (`crates/north-kernel/src/exec/`)
   - Composes all core subsystem tables (`ObjectTable`, `HandleTable`, `ObjectDirectory`, `EventObjectTable`, `SemaphoreObjectTable`, `MutantObjectTable`, `TimerObjectTable`, `SectionObjectTable`, `Scheduler`, `FileStore`, `RegistryHive`, `DeviceStack`, `PendingIoQueue`, `VirtualSpaceAllocator`, `VirtualMemoryTable`) behind a single `NorthExecutive::dispatch_syscall` entry point and `UserMemory` trait (`SliceUserMemory` for host/oracle, `RawUserMemory` for `north-boot`).
   - **15 disjoint per-manager files** (`crates/north-kernel/src/exec/managers/{alpc,cm,dbg,etw,ex,io,job,ke,ktm,misc,mm,ob,power,ps,se}.rs`): up to 15 Hydrogen agents work concurrently with **zero merge conflicts** and ~100x smaller file context than the old monoliths.
   - `python scripts/north_port.py sync-ssdt` automatically scans all 15 manager files and regenerates the `O(1)` 489-entry Win11 24H2 / Server 2025 jump table in `crates/north-kernel/src/exec/ssdt_table.rs`.

2. **Bulk Live Windows Contract Harvester (`harvest-all`)**
   - `python scripts/north_port.py harvest-all` sweeps **342 live Windows `ntdll.dll` info classes** (`object`, `process`, `thread`, `token`, `system`) in ~2 seconds and emits compiling `#![no_std]` `InfoClassTable` modules + unit tests directly into `crates/north-kernel/src/exec/contracts/` and black-box JSON evidence into `analysis/evidence/contracts/`.

3. **Live Windows vs. `NorthExecutive` Differential Oracle (`oracle`)**
   - `crates/north-kernel/src/bin/north_oracle.rs` runs `#![no_std]` `NorthExecutive` over stdin/stdout IPC in host mode (zero QEMU wait, zero external crates).
   - `python scripts/north_port.py oracle` executes **541+ differential parity checks** side-by-side against live Windows `ntdll.dll` and recorded contracts in under a second (warm build), reporting exact status mismatches per manager.

4. **Hydrogen Swarm Factory (`scripts/north_factory.py`)**
   - Shards all 489 NT syscalls into 3 conflict-free parallel waves (Wave 1: 8 core managers, Wave 2: 3 IPC/Dbg/Job managers, Wave 3: 4 platform/extended managers) and emits token-minimized, self-contained mission prompts for each Hydrogen agent.

5. **Clean-Room Public C ABI Header Retranslator (`c2rust`) & `fast-decomp` Inventory Bridge**
   - Translates public WDK/SDK/phnt C headers (`#define`, enums, `typedef struct`/`union`, `#pragma pack`, SAL-annotated `Nt*` prototypes) into `#![no_std]` `#[repr(C)]` Rust + exact x64 MSVC `size_of`/`align_of`/`offset_of!` tests. Strictly rejects C function bodies (`CLEAN-ROOM BLOCKED`).

---

## Command Reference

```powershell
# 1. Re-harvest all 5 live Windows NT info-class families (~2.3s)
python scripts/north_port.py harvest-all

# 2. Auto-wire all handlers in crates/north-kernel/src/exec/managers/*.rs into the 489-slot SSDT
python scripts/north_port.py sync-ssdt

# 3. Run the live Windows ntdll vs. NorthExecutive differential oracle (541+ checks)
python scripts/north_port.py oracle
python scripts/north_port.py oracle --manager Ps

# 4. View 15-manager Hydrogen Swarm Factory dashboard & emit all 15 conflict-free mission packs
python scripts/north_factory.py status
python scripts/north_factory.py emit-all
python scripts/north_factory.py mission --manager Mm

# 5. Run the post-wave verification gate (sync-ssdt + north-kernel nextest + live oracle + validate_repo)
python scripts/north_factory.py verify

# 6. Translate a public C ABI header into #![no_std] Rust + x64 layout assertions
python scripts/north_port.py c2rust path\to\nt_abi.h --out crates\north-abi\src\generated_abi.rs

# 7. Fast cached local dev shortcuts (auto-enables sccache + cargo-nextest)
.\scripts\dev.ps1 test north-kernel
.\scripts\dev.ps1 oracle
.\scripts\dev.ps1 factory
.\scripts\dev.ps1 missions
```

## Clean-Room Boundary (`AGENTS.md` §3–4)

- `c2rust` rejects any C function body; it translates public interface declarations only.
- `harvest-all`, `probe`, `contract2rust`, and `oracle` derive contracts strictly from black-box live Windows `ntdll.dll` behavior.
- `fast-decomp-facts` keeps raw decompiler output under gitignored `target/north-analysis/` and emits `state = "draft"` inventory stubs only.
